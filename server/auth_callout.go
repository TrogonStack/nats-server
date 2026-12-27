// Copyright 2022-2026 The NATS Authors
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
// http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package server

import (
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"
	"unicode"

	"github.com/nats-io/jwt/v2"
	"github.com/nats-io/nkeys"
)

const (
	AuthCalloutSubject    = "$SYS.REQ.USER.AUTH"
	AuthReauthSubject     = "$SYS.REQ.USER.REAUTH"
	AuthRequestSubject    = "nats-authorization-request"
	AuthRequestXKeyHeader = "Nats-Server-Xkey"

	// Auth callout replies are sent to the server's response inboxes.
	authCalloutReplySubjects = "$SYS._INBOX.>"
)

func titleCase(m string) string {
	r := []rune(m)
	if len(r) == 0 {
		return _EMPTY_
	}
	return string(append([]rune{unicode.ToUpper(r[0])}, r[1:]...))
}

// A binding belongs to one login. All mutable fields are protected by client.mu.
type calloutBinding struct {
	id, account                 string
	proxyRequired, trustedProxy bool
	pending                     chan struct{}
	changingSubs                bool
	ready                       chan struct{}
}

// Lock should be held.
func (c *client) clearCalloutBinding() {
	if b := c.reauth; b != nil && b.pending != nil {
		close(b.pending)
	}
	c.reauth = nil
}

func (c *client) finishCalloutSubChange(b *calloutBinding) {
	c.mu.Lock()
	b.changingSubs = false
	if b.ready != nil {
		close(b.ready)
		b.ready = nil
	}
	c.mu.Unlock()
}

// Until jwt.AuthorizationRequest has reauth_id, sign only the fields
// needed to identify this exchange. Do not forward login credentials.
func encodeReauthRequest(req *jwt.AuthorizationRequestClaims, kp nkeys.KeyPair, id string) (string, error) {
	if kp.Algorithm().IsPostQuantum() {
		var err error
		if req.Server.PublicKey, err = kp.PublicKey(); err != nil {
			return _EMPTY_, err
		}
	}
	claim := jwt.GenericClaims{ClaimsData: req.ClaimsData, Data: map[string]any{
		"type":        jwt.AuthorizationRequestClaim,
		"server_id":   req.Server,
		"user_nkey":   req.UserNkey,
		"client_info": jwt.ClientInformation{ID: req.ClientInformation.ID},
		"reauth_id":   id,
	}}
	return claim.Encode(kp)
}

// Read the extension only after verifying the original token as a typed claim.
func reauthID(token string) (string, error) {
	ut, err := jwt.ParseGenericUnverified(token)
	if err != nil {
		return _EMPTY_, err
	}
	claim, ok := ut.UnverifiedClaims().(*jwt.GenericClaims)
	if !ok {
		return _EMPTY_, errors.New("invalid callout claim")
	}
	v, present := claim.Data["reauth_id"]
	if !present {
		return _EMPTY_, nil
	}
	id, ok := v.(string)
	if !ok || id == _EMPTY_ {
		return _EMPTY_, errors.New("invalid reauth_id")
	}
	return id, nil
}

// Each REAUTH has its own result. A late callback must never write to
// another request for the same login.
type reauthCallout struct {
	binding   *calloutBinding
	code      int
	clientErr coreErrorCode
	grant     *NkeyUser
	claims    *jwt.UserClaims
}

func (s *Server) reauthorizeClient(cid uint64, id string) *ApiError {
	missing := &ApiError{Code: http.StatusNotFound, Description: "No matching client login"}
	c := s.getClient(cid)
	if c == nil {
		return missing
	}
	c.mu.Lock()
	b := c.reauth
	if b == nil || b.id != id || c.isClosed() || c.authDeadlinePassed() {
		c.mu.Unlock()
		return missing
	}
	if b.pending != nil {
		c.mu.Unlock()
		return &ApiError{Code: http.StatusConflict, Description: "Reauthorization in progress"}
	}
	b.pending = make(chan struct{})
	c.mu.Unlock()

	req := &reauthCallout{binding: b, code: http.StatusServiceUnavailable, clientErr: coreAuthorization}
	authorized, _ := s.runAuthCallout(c, s.getOpts(), b.proxyRequired, b.trustedProxy, _EMPTY_, req)
	c.mu.Lock()
	if c.reauth != b || c.isClosed() || c.authDeadlinePassed() {
		c.mu.Unlock()
		return missing
	}
	b.pending = nil
	if authorized {
		c.mu.Unlock()
		return nil
	}
	// Mark this login closed before a repeated CONNECT can replace it.
	c.enqueueError(coreError{Code: req.clientErr}, "Authorization Violation")
	c.markConnAsClosed(AuthenticationViolation)
	c.mu.Unlock()
	c.closeConnection(AuthenticationViolation)
	var description string
	switch req.code {
	case http.StatusForbidden:
		description = "Authorization service denied access"
	case http.StatusServiceUnavailable:
		description = "Authorization service unavailable"
	case http.StatusGatewayTimeout:
		description = "Authorization service timed out"
	default:
		description = "Invalid authorization response"
	}
	return &ApiError{Code: req.code, Description: description}
}

// Lock should be held.
func (c *client) authDeadlinePassed() bool {
	return !c.expires.IsZero() && !time.Now().Before(c.expires)
}

// Account read lock held.
func (a *Account) calloutClaimsCurrentLocked(claimGen, signerGen uint64) bool {
	return a.claimGen == claimGen && a.signerGen == signerGen && !a.IsExpired() && !a.removed.Load()
}

// Account updates can change placement and permissions without rotating signers.
type calloutPolicy struct {
	authClaims, authSigners     uint64
	targetClaims, targetSigners uint64
}

func (p *calloutPolicy) allows(auth, target *Account, grant *jwt.UserClaims) bool {
	auth.mu.RLock()
	current := auth.extAuth != nil && auth.calloutClaimsCurrentLocked(p.authClaims, p.authSigners)
	auth.mu.RUnlock()
	if !current {
		return false
	}
	target.mu.RLock()
	defer target.mu.RUnlock()
	return target.calloutClaimsCurrentLocked(p.targetClaims, p.targetSigners) &&
		!(grant.BearerToken && target.disallowBearer) &&
		!isRevoked(target.usersRevoked, grant.Subject, grant.IssuedAt)
}

// Process a callout on this client's behalf.
func (s *Server) processClientOrLeafCallout(c *client, opts *Options, proxyRequired, trustedProxy bool, ujwt string) (authorized bool, errStr string) {
	return s.runAuthCallout(c, opts, proxyRequired, trustedProxy, ujwt, nil)
}

func (s *Server) runAuthCallout(c *client, opts *Options, proxyRequired, trustedProxy bool, ujwt string, reauth *reauthCallout) (authorized bool, errStr string) {
	isOperatorMode := s.isOperatorMode()
	canBind := c.kind == CLIENT && !c.isMqtt()
	if opts.RequireReauth && !canBind {
		return false, "Connection does not support reauthorization"
	}

	// this is the account the user connected in, or the one running the callout
	requestSubject := AuthCalloutSubject
	var acc *Account
	if reauth != nil {
		requestSubject = AuthReauthSubject
		var err error
		acc, err = s.LookupAccount(reauth.binding.account)
		if err != nil || (isOperatorMode && !acc.hasExternalAuth()) ||
			(!isOperatorMode && (opts.AuthCallout == nil || opts.AuthCallout.Account != reauth.binding.account)) {
			return false, "Auth callout unavailable"
		}
		if !acc.SubscriptionInterest(requestSubject) && !s.hasGatewayInterest(acc.Name, requestSubject) {
			return false, "No auth callout responder"
		}
	} else if !isOperatorMode && opts.AuthCallout != nil && opts.AuthCallout.Account != _EMPTY_ {
		aname := opts.AuthCallout.Account
		var err error
		acc, err = s.LookupAccount(aname)
		if err != nil {
			errStr = fmt.Sprintf("No valid account %q for auth callout request: %v", aname, err)
			s.Warnf(errStr)
			return false, errStr
		}
	} else {
		acc = c.acc
		if isOperatorMode && !acc.hasExternalAuth() {
			errStr = fmt.Sprintf("%s not mapped to an external authorization account", c.kindString())
			s.Warnf(errStr)
			return false, errStr
		}
	}
	if acc == nil {
		// FIX for https://github.com/nats-io/nats-server/issues/7841
		// hand rolled creds on leafnode became crasher here
		errStr = fmt.Sprintf("%s not mapped to a callout account", c.kindString())
		s.Warnf(errStr)
		return false, errStr
	}

	// Check if we have been requested to encrypt.
	var xkp nkeys.KeyPair
	var xkey string
	var pubAccXKey string
	if !isOperatorMode && opts.AuthCallout != nil && opts.AuthCallout.XKey != _EMPTY_ {
		pubAccXKey = opts.AuthCallout.XKey
	} else if isOperatorMode {
		pubAccXKey = acc.externalAuthXKey()
	}
	// If set grab server's matching xkey keypair and public key (X25519 or X-Wing).
	if pubAccXKey != _EMPTY_ {
		// These are only set on creation, so lock not needed.
		if xkp, xkey = s.serverXKeyFor(pubAccXKey); xkp == nil {
			errStr = fmt.Sprintf("auth callout not available for account %q", acc.Name)
			s.Warnf(errStr)
			return false, errStr
		}
	}

	// Determine outbound request signing mode:
	// - Non-operator mode: classical Ed25519 unless XKey is X-Wing or Issuer is PQ or Ed25519 is disallowed.
	// - Operator mode: PQ ML-DSA when XKey is X-Wing, OR all AuthUsers are PQ, OR Ed25519 is disallowed;
	//   otherwise classical Ed25519 for zero-downtime rolling callout upgrades.
	// Outbound request subject is always immutable account ID (acc.Name) or configured issuer.
	var useClassical bool
	var jwtSub string
	edAllowed := s.isKeyAlgorithmAllowed(nkeys.AlgEd25519)
	if !isOperatorMode && opts.AuthCallout != nil {
		jwtSub = canonicalKeyID(opts.AuthCallout.Issuer)
		allPQAuthUsers := len(opts.AuthCallout.AuthUsers) > 0
		for _, u := range opts.AuthCallout.AuthUsers {
			if !nkeys.IsValidPublicUserKey(u) || !nkeys.Algorithm(u).IsPostQuantum() {
				allPQAuthUsers = false
				break
			}
		}
		useClassical = edAllowed &&
			!allPQAuthUsers &&
			nkeys.Algorithm(pubAccXKey) != nkeys.AlgXWingMLDSA44 &&
			nkeys.Algorithm(opts.AuthCallout.Issuer) == nkeys.AlgEd25519
	} else {
		jwtSub = acc.Name
		useClassical = !acc.usePQAuthCallout(edAllowed)
	}
	reqKP, reqServerID, err := s.authCalloutSigner(useClassical)
	if err != nil {
		errStr = fmt.Sprintf("Auth callout not available for account %q: %v", acc.Name, err)
		s.Warnf(errStr)
		return false, errStr
	}

	// Create a one-time classical Ed25519 keypair for the user. We will expect its
	// canonical ID in the signed response to prevent replay attacks while staying
	// compact and compatible with both classical and post-quantum callout services.
	ukp, _ := nkeys.CreatePairWithAlg(nkeys.PrefixByteUser, nkeys.AlgEd25519)
	pub, _ := ukp.ID()

	// Shutdown() stops eventing before it closes the listeners, so a client can
	// get here after the system account is gone.
	s.mu.RLock()
	if s.sys == nil {
		s.mu.RUnlock()
		errStr = "Authorization callout not available, eventing shut down"
		s.Debugf(errStr)
		return false, errStr
	}
	reply := s.newRespInbox()
	s.mu.RUnlock()
	respCh := make(chan string, 1)
	var binding *calloutBinding
	var denied bool
	var replied atomic.Bool
	var policy calloutPolicy

	decodeResponse := func(rc *client, rmsg []byte, acc *Account) (*jwt.UserClaims, string, error) {
		account := acc.Name
		_, msg := rc.msgParts(rmsg)

		// This signals not authorized.
		// Since this is an account subscription will always have "\r\n".
		if len(msg) <= LEN_CR_LF {
			denied = true
			return nil, _EMPTY_, fmt.Errorf("auth callout violation: %q on account %q", "no reason supplied", account)
		}
		// Strip trailing CRLF.
		msg = msg[:len(msg)-LEN_CR_LF]
		// If we sent an encrypted request the response could be encrypted as well.
		// we are expecting the input to be `eyJ` if it is a JWT
		if xkp != nil && len(msg) > 0 && !bytes.HasPrefix(msg, []byte(jwtPrefix)) {
			var err error
			msg, err = xkp.Open(msg, pubAccXKey)
			if err != nil {
				return nil, _EMPTY_, fmt.Errorf("error decrypting auth callout response on account %q: %v", account, err)
			}
		}

		// Inbound responses accept any valid key from the account/issuer allowed by server
		// allowed_algorithms, independent of outbound request signing mode.
		verifyOpts := s.verifyOptions()
		var resolveRespKey jwt.KeyResolver
		if isOperatorMode {
			resolveRespKey = acc.resolveKey
		} else if opts.AuthCallout != nil && opts.AuthCallout.Issuer != _EMPTY_ {
			expectedIssuer := opts.AuthCallout.Issuer
			expectedID := canonicalKeyID(expectedIssuer)
			resolveRespKey = func(issuerID string) (string, bool) {
				if issuerID == expectedID {
					return expectedIssuer, true
				}
				return _EMPTY_, false
			}
		}
		respClaims, err := jwt.DecodeWithResolver(string(msg), resolveRespKey, verifyOpts...)
		if err != nil {
			if errors.Is(err, jwt.ErrUnknownIssuer) {
				return nil, _EMPTY_, errors.New("auth callout signing key is unknown")
			}
			return nil, _EMPTY_, err
		}
		cr, ok := respClaims.(*jwt.AuthorizationResponseClaims)
		if !ok {
			return nil, _EMPTY_, errors.New("not authorization response claim")
		}
		vr := jwt.CreateValidationResults()
		cr.Validate(vr)
		if len(vr.Issues) > 0 {
			return nil, _EMPTY_, fmt.Errorf("authorization response had validation errors: %v", vr.Issues[0])
		}

		// the subject is the user id
		if cr.Subject != pub {
			return nil, _EMPTY_, errors.New("auth callout violation: auth callout response is not for expected user")
		}

		// check the audience to match the exact server ID sent in this request
		if cr.Audience != reqServerID {
			return nil, _EMPTY_, errors.New("auth callout violation: auth callout response is not for server")
		}

		// Always verify outer response issuer authorization (even when encrypted).
		if isOperatorMode {
			// A key other than the account must name the account as issuer account.
			// Ed25519 signing keys may leave it unset, as callout services did before PQ support.
			if cr.IssuerAccount == _EMPTY_ {
				if cr.Issuer != account && nkeys.Algorithm(cr.Issuer) != nkeys.AlgEd25519 {
					return nil, _EMPTY_, fmt.Errorf("auth callout response signed by %q must set issuer_account to the callout account %q", cr.Issuer, account)
				}
			} else if cr.IssuerAccount != account {
				return nil, _EMPTY_, fmt.Errorf("auth callout response issuer account %q is not the callout account", cr.IssuerAccount)
			}
			// The signer must be the callout account or one of its unscoped signing keys.
			if scope, ok, gen := acc.hasIssuerWithGen(cr.Issuer); !ok || scope != nil {
				return nil, _EMPTY_, errors.New("auth callout signing key is unknown")
			} else {
				policy.authSigners = gen
			}
		} else if opts.AuthCallout == nil || cr.Issuer != canonicalKeyID(opts.AuthCallout.Issuer) {
			// The signer must be the configured issuer.
			return nil, _EMPTY_, errors.New("auth callout signing key is unknown")
		}

		// check if had an error message from the auth account
		if cr.Error != _EMPTY_ {
			denied = true
			return nil, _EMPTY_, fmt.Errorf("auth callout service returned an error: %v", cr.Error)
		}

		id, err := reauthID(string(msg))
		if err != nil || (reauth != nil && id != reauth.binding.id) || (reauth == nil && id != _EMPTY_ && id != pub) {
			return nil, _EMPTY_, errors.New("invalid auth callout reauth_id")
		}
		if reauth == nil && canBind && id != _EMPTY_ {
			binding = &calloutBinding{id: id, account: account, proxyRequired: proxyRequired, trustedProxy: trustedProxy}
		}

		// Parse and verify the returned User JWT using the issuing account's keys.
		ut, err := jwt.ParseUnverified(cr.Jwt)
		if err != nil {
			return nil, _EMPTY_, err
		}
		if ut.Type() != jwt.UserClaim {
			return nil, _EMPTY_, errors.New("not user claim")
		}
		var verified jwt.Claims
		if isOperatorMode {
			uIssuerAcc := ut.Issuer()
			if ia := ut.IssuerAccount(); ia != _EMPTY_ {
				uIssuerAcc = ia
			}
			if uIssuerAcc != account && !acc.isAllowedAcount(uIssuerAcc) {
				return nil, _EMPTY_, fmt.Errorf("account %q not permitted as valid account option for auth callout for account %q",
					ut.Issuer(), account)
			}
			targetAcc, lerr := s.LookupAccount(uIssuerAcc)
			if lerr != nil {
				return nil, _EMPTY_, fmt.Errorf("no valid account %q for auth callout response on account %q: %v", uIssuerAcc, account, lerr)
			}
			targetAcc.mu.RLock()
			policy.targetClaims = targetAcc.claimGen
			tIssuer := targetAcc.Issuer
			tClaimAlg := targetAcc.claimAlg
			tClaimJWT := targetAcc.claimJWT
			targetAcc.mu.RUnlock()
			if !s.isTrustedIssuer(tIssuer) {
				return nil, _EMPTY_, errors.New("target account JWT not signed by trusted operator")
			}
			if tClaimAlg == _EMPTY_ && tClaimJWT != _EMPTY_ {
				if tUT, err := jwt.ParseUnverified(tClaimJWT); err == nil {
					tClaimAlg = tUT.Algorithm()
				}
			}
			if tClaimAlg != _EMPTY_ && !s.isJWTAlgorithmAllowed(tClaimAlg) {
				return nil, _EMPTY_, fmt.Errorf("target account JWT uses disallowed algorithm %q", tClaimAlg)
			}
			verified, err = ut.Verify(targetAcc.resolveKey, verifyOpts...)
		} else {
			verified, err = ut.Verify(resolveRespKey, verifyOpts...)
		}
		if err != nil {
			return nil, _EMPTY_, err
		}
		uc, ok := verified.(*jwt.UserClaims)
		if !ok {
			return nil, _EMPTY_, errors.New("not user claim")
		}
		return uc, ut.Algorithm(), nil
	}

	// getIssuerAccount returns the issuer (as per JWT) - it also asserts that
	// only in operator mode we expect to receive `issuer_account`.
	getIssuerAccount := func(arc *jwt.UserClaims, account string) (string, error) {
		// Make sure correct issuer.
		var issuer string
		if opts.AuthCallout != nil {
			issuer = canonicalKeyID(opts.AuthCallout.Issuer)
		} else {
			// Operator mode is who we send the request on unless switching accounts.
			issuer = acc.Name
		}

		// the jwt issuer can be a signing key
		jwtIssuer := arc.Issuer
		if arc.IssuerAccount != _EMPTY_ {
			if !isOperatorMode {
				// this should be invalid - effectively it would allow the auth callout
				// to issue on another account which may be allowed given the configuration
				// where the auth callout account can handle multiple different ones..
				return _EMPTY_, fmt.Errorf("error non operator mode account %q: attempted to use issuer_account", account)
			}
			jwtIssuer = arc.IssuerAccount
		}

		if jwtIssuer != issuer {
			if !isOperatorMode {
				return _EMPTY_, fmt.Errorf("wrong issuer for auth callout response on account %q, expected %q got %q", account, issuer, jwtIssuer)
			} else if !acc.isAllowedAcount(jwtIssuer) {
				return _EMPTY_, fmt.Errorf("account %q not permitted as valid account option for auth callout for account %q",
					arc.Issuer, account)
			}
		}
		return jwtIssuer, nil
	}

	getExpirationAndAllowedConnections := func(arc *jwt.UserClaims, account string) (time.Duration, map[string]struct{}, error) {
		if !validateSrc(arc, c.host) {
			c.Errorf("Bad src Ip %s", c.host)
			return 0, nil, fmt.Errorf("authorized user on account %q not allowed from source %q", account, c.host)
		}
		allowNow, expiration := validateTimes(arc)
		if !allowNow {
			c.Errorf("Outside connect times")
			return 0, nil, fmt.Errorf("authorized user on account %q outside of valid connect times", account)
		}

		allowedConnTypes, err := convertAllowedConnectionTypes(arc.User.AllowedConnectionTypes)
		if err != nil {
			c.Debugf("%v", err)
			if len(allowedConnTypes) == 0 {
				return 0, nil, fmt.Errorf("authorized user on account %q using invalid connection type", account)
			}
		}
		if !c.connectionTypeAllowed(allowedConnTypes) {
			return 0, nil, fmt.Errorf("authorized user on account %q not allowed to use connection type", account)
		}
		return expiration, allowedConnTypes, nil
	}

	assignAccountAndPermissions := func(arc *jwt.UserClaims, account string) (*Account, error) {
		// Apply to this client.
		var err error
		issuerAccount, err := getIssuerAccount(arc, account)
		if err != nil {
			return nil, err
		}

		// if we are not in operator mode, they can specify placement as a tag
		var placement string
		if !isOperatorMode {
			// only allow placement if we are not in operator mode
			placement = arc.Audience
		} else {
			placement = issuerAccount
		}

		targetAcc, err := s.LookupAccount(placement)
		if err != nil {
			return nil, fmt.Errorf("no valid account %q for auth callout response on account %q: %v", placement, account, err)
		}
		if isOperatorMode {
			if (arc.IssuerAccount == _EMPTY_ && arc.Issuer != targetAcc.Name) ||
				(arc.IssuerAccount != _EMPTY_ && arc.IssuerAccount != targetAcc.Name) {
				return nil, fmt.Errorf("user JWT issuer account mismatch for %q", targetAcc.Name)
			}
			// this will validate the signing key that emitted the user, and if it is a signing
			// key it assigns the permissions from the target account
			scope, ok, gen := targetAcc.hasIssuerWithGen(arc.Issuer)
			if !ok {
				return nil, fmt.Errorf("user JWT issuer %q is not known", arc.Issuer)
			}
			policy.targetSigners = gen
			if scope != nil {
				// this possibly has to be different because it could just be a plain issued by a non-scoped signing key
				if err := scope.ValidateScopedSigner(arc); err != nil {
					return nil, fmt.Errorf("user JWT is not valid: %v", err)
				} else if uSc, ok := scope.(*jwt.UserScope); !ok {
					return nil, fmt.Errorf("user JWT is not a valid scoped user")
				} else if arc.User.UserPermissionLimits, err = processUserPermissionsTemplate(uSc.Template, arc, targetAcc); err != nil {
					return nil, fmt.Errorf("user JWT generated invalid permissions: %v", err)
				}
			}
		}
		return targetAcc, nil
	}

	reject := func(reason string) {
		if reauth == nil {
			c.authViolation()
		}
		respCh <- reason
	}

	processReply := func(_ *subscription, rc *client, racc *Account, subject, reply string, rmsg []byte) {
		// Only handle the first reply, later ones would block on respCh or override the result.
		if !replied.CompareAndSwap(false, true) {
			return
		}
		if isOperatorMode {
			racc.mu.RLock()
			policy.authClaims = racc.claimGen
			racc.mu.RUnlock()
		}
		if reauth != nil && trustedProxy {
			c.mu.Lock()
			sig := c.opts.ProxySig
			c.mu.Unlock()
			_, trustedProxy = s.checkProxySignature(c, opts, sig, false)
		}
		arc, userAlg, err := decodeResponse(rc, rmsg, racc)
		if err != nil {
			reject(titleCase(err.Error()))
			return
		}
		// If the caller had established that the user should go through a proxy,
		// or if the `arc` JWT requires it, and we don't have a trusted proxy,
		// reject the connection.
		if (proxyRequired || arc.ProxyRequired) && !trustedProxy {
			err = ErrAuthProxyRequired
			if reauth == nil {
				c.setAuthError(err)
			}
			reject(titleCase(err.Error()))
			return
		}
		vr := jwt.CreateValidationResults()
		arc.Validate(vr)
		if len(vr.Issues) > 0 {
			reject(fmt.Sprintf("Error validating user JWT: %v", vr.Issues[0]))
			return
		}

		// Make sure that the user is what we requested.
		if arc.Subject != pub {
			reject(fmt.Sprintf("Expected authorized user of %q but got %q on account %q", pub, arc.Subject, racc.Name))
			return
		}

		targetAcc, err := assignAccountAndPermissions(arc, racc.Name)
		if err != nil {
			reject(titleCase(err.Error()))
			return
		}

		// Checked after the scoped template, which may restrict connection types.
		expiration, allowedConnTypes, err := getExpirationAndAllowedConnections(arc, racc.Name)
		if err != nil {
			reject(titleCase(err.Error()))
			return
		}

		// The scoped template may have introduced a proxy requirement.
		if arc.ProxyRequired && !trustedProxy {
			err = ErrAuthProxyRequired
			if reauth == nil {
				c.setAuthError(err)
			}
			reject(titleCase(err.Error()))
			return
		}

		if reauth != nil {
			// Only the waiting request may apply a grant. The callback
			// can finish after timeout, disconnect or a new CONNECT.
			reauth.grant = buildInternalNkeyUser(arc, allowedConnTypes, targetAcc)
			reauth.grant.jwtAlg = userAlg
			reauth.claims = arc
			respCh <- _EMPTY_
			return
		}

		if isOperatorMode && binding != nil && !policy.allows(racc, targetAcc, arc) {
			reject("Auth callout grant rejected by account policy")
			return
		}

		c.mu.Lock()
		if binding == nil && (opts.RequireReauth || s.getOpts().RequireReauth) {
			c.mu.Unlock()
			reject("Missing required auth callout reauth_id")
			return
		}
		// The sentinel authenticated the callout request. Its JWT does not
		// describe the user being registered in the target account.
		c.opts.JWT = _EMPTY_
		c.mu.Unlock()

		// Build internal user and bind to the targeted account.
		nkuser := buildInternalNkeyUser(arc, allowedConnTypes, targetAcc)
		nkuser.jwtAlg = userAlg
		if err := c.RegisterNkeyUser(nkuser); err != nil {
			c.authViolation()
			respCh <- fmt.Sprintf("Could not register auth callout user: %v", err)
			return
		}
		if isOperatorMode {
			// Registration can overlap a claim update. Recheck the grant
			// once the target account can see the client.
			if binding != nil && !policy.allows(racc, targetAcc, arc) {
				reject("Auth callout account policy changed during login")
				return
			}
			if binding == nil && (!racc.signersUnchangedSince(policy.authSigners) ||
				!targetAcc.signersUnchangedSince(policy.targetSigners)) {
				reject("Auth callout signing keys changed during the callout")
				return
			}
		}

		c.mu.Lock()
		// Clear sentinel pubKey unconditionally so allowed_algorithms reload does not
		// mistake the sentinel's classical subject for an NKey-authenticated user.
		c.pubKey = _EMPTY_
		// See if the response wants to override the username.
		if arc.Name != _EMPTY_ {
			c.opts.Username = arc.Name
			// Clear any others.
			c.opts.Nkey = _EMPTY_
			c.opts.Token = _EMPTY_
		}
		// Carry the user's tags and name onto the client, as with regular JWT auth.
		c.tags = arc.Tags
		c.nameTag = arc.Name
		if isOperatorMode && binding != nil {
			// A bound grant can shorten the sentinel's deadline, never replace
			// it with a later expiry or leave its timer untracked.
			if c.authDeadlinePassed() || c.shortenAuthDeadline(arc) != nil {
				c.mu.Unlock()
				reject("Auth callout grant expired during login")
				return
			}
		} else {
			c.setExpirationLocked(arc.Claims(), expiration)
		}
		c.mu.Unlock()

		respCh <- _EMPTY_
	}

	// create a subscription to receive a response from the authcallout
	sub, err := acc.subscribeInternal(reply, processReply)
	if err != nil {
		errStr = fmt.Sprintf("Error setting up reply subscription for auth request: %v", err)
		s.Warnf(errStr)
		return false, errStr
	}
	defer acc.unsubscribeInternal(sub)

	// Build our request claims - jwtSub was resolved above.
	// The public key of the server, if set is available on Varz.Key
	// This means that when a service connects, it can now peer
	// authenticate if it wants to - but that also means that it needs to be
	// listening to cluster changes
	claim := jwt.NewAuthorizationRequestClaims(jwtSub)
	claim.Audience = AuthRequestSubject
	// Set expected public user nkey.
	claim.UserNkey = pub

	s.mu.RLock()
	claim.Server = jwt.ServerID{
		Name:    s.info.Name,
		Host:    s.info.Host,
		ID:      reqServerID,
		Version: s.info.Version,
		Cluster: s.info.Cluster,
	}
	s.mu.RUnlock()

	// Tags
	claim.Server.Tags = s.getOpts().Tags

	// Check if we have been requested to encrypt.
	// FIXME: possibly this public key also needs to be on the
	//  Varz, because then it can be peer verified?
	if xkp != nil {
		claim.Server.XKey = xkey
	}

	authTimeout := secondsToDuration(s.getOpts().AuthTimeout)
	claim.Expires = time.Now().Add(time.Duration(authTimeout)).UTC().Unix()

	// Grab client info for the request.
	c.mu.Lock()
	if reauth == nil {
		c.fillClientInfo(&claim.ClientInformation)
		c.fillConnectOpts(&claim.ConnectOptions, ujwt)
		// If we have a sig in the client opts, fill in nonce.
		if claim.ConnectOptions.SignedNonce != _EMPTY_ {
			claim.ClientInformation.Nonce = string(c.nonce)
		}
	}

	// TLS
	if reauth == nil && c.flags.isSet(handshakeComplete) && c.nc != nil {
		var ct jwt.ClientTLS
		conn := c.nc.(*tls.Conn)
		cs := conn.ConnectionState()
		ct.Version = tlsVersion(cs.Version)
		ct.Cipher = tls.CipherSuiteName(cs.CipherSuite)
		// Check verified chains.
		for _, vs := range cs.VerifiedChains {
			var certs []string
			for _, c := range vs {
				blk := &pem.Block{
					Type:  "CERTIFICATE",
					Bytes: c.Raw,
				}
				certs = append(certs, string(pem.EncodeToMemory(blk)))
			}
			ct.VerifiedChains = append(ct.VerifiedChains, certs)
		}
		// If we do not have verified chains put in peer certs.
		if len(ct.VerifiedChains) == 0 {
			for _, c := range cs.PeerCertificates {
				blk := &pem.Block{
					Type:  "CERTIFICATE",
					Bytes: c.Raw,
				}
				ct.Certs = append(ct.Certs, string(pem.EncodeToMemory(blk)))
			}
		}
		claim.TLS = &ct
	}
	c.mu.Unlock()

	var b string
	var canceled <-chan struct{}
	if reauth != nil {
		canceled = reauth.binding.pending
		claim.ClientInformation.ID = c.cid
		b, err = encodeReauthRequest(claim, reqKP, reauth.binding.id)
	} else {
		b, err = claim.Encode(reqKP)
	}
	if err != nil {
		errStr = fmt.Sprintf("Error encoding auth request claim on account %q: %v", acc.Name, err)
		s.Warnf(errStr)
		return false, errStr
	}
	req := []byte(b)
	var hdr []byte

	// Check if we have been asked to encrypt.
	if xkp != nil {
		req, err = xkp.Seal([]byte(req), pubAccXKey)
		if err != nil {
			errStr = fmt.Sprintf("Error encrypting auth request claim on account %q: %v", acc.Name, err)
			s.Warnf(errStr)
			return false, errStr
		}
		hdr = genHeader(hdr, AuthRequestXKeyHeader, xkey)
	}

	// Send out our request.
	if err := s.sendInternalAccountMsgWithReply(acc, requestSubject, reply, hdr, req, false); err != nil {
		errStr = fmt.Sprintf("Error sending authorization request: %v", err)
		s.Debugf(errStr)
		return false, errStr
	}
	select {
	case errStr = <-respCh:
		if reauth != nil {
			if denied {
				reauth.code = http.StatusForbidden
				return false, errStr
			}
			if reauth.grant == nil {
				reauth.code = http.StatusBadGateway
				return false, errStr
			}
			if err := reauth.apply(c, opts, acc, &policy); err != nil {
				if err == ErrTooManySubs {
					reauth.clientErr = coreSubLimitReduced
				}
				reauth.code = http.StatusBadGateway
				return false, errStr
			}
			return true, _EMPTY_
		}
		if authorized = errStr == _EMPTY_; !authorized {
			s.Warnf(errStr)
		} else {
			// Only the waiting login may publish the binding. Recheck the
			// current policy under the same lock used by the reload scan.
			c.mu.Lock()
			if c.isClosed() {
				c.mu.Unlock()
				return false, "Client login ended"
			}
			if binding == nil && s.getOpts().RequireReauth {
				c.mu.Unlock()
				return false, "Missing required auth callout reauth_id"
			}
			c.flags.set(authCallout)
			c.reauth = binding
			c.mu.Unlock()
		}
	case <-canceled:
		return false, "Client login ended"
	case <-time.After(authTimeout):
		if reauth != nil {
			reauth.code = http.StatusGatewayTimeout
		}
		s.Debugf(fmt.Sprintf("Authorization callout response not received in time on account %q", acc.Name))
	}

	return authorized, errStr
}

func (r *reauthCallout) apply(c *client, opts *Options, acc *Account, policy *calloutPolicy) error {
	targetAcc := r.grant.Account
	isOperatorMode := c.srv.isOperatorMode()
	deny := targetAcc.hasExternalAuth() || (!isOperatorMode && targetAcc == acc)
	return c.applyAuthorization(r.grant, r.binding, deny, func() error {
		if c.authDeadlinePassed() || c.srv.getOpts() != opts {
			return ErrAuthentication
		}
		if isOperatorMode && !policy.allows(acc, targetAcc, r.claims) {
			return ErrAuthentication
		}
		return c.shortenAuthDeadline(r.claims)
	})
}

// A callout grant can shorten the current deadline but cannot renew it.
// Lock should be held.
func (c *client) shortenAuthDeadline(claims *jwt.UserClaims) error {
	var deadline time.Time
	if claims.Expires != 0 {
		deadline = time.Unix(claims.Expires, 0)
	}
	now := time.Now()
	allowed, validFor := validateTimesAt(claims, now)
	if !allowed {
		return ErrAuthentication
	}
	if validFor > 0 {
		if until := now.Add(validFor); deadline.IsZero() || until.Before(deadline) {
			deadline = until
		}
	}
	if deadline.IsZero() || (!c.expires.IsZero() && !deadline.Before(c.expires)) {
		return nil
	}
	if !deadline.After(time.Now()) || !c.clearAuthTimer() {
		return ErrAuthentication
	}
	c.setExpirationTimerUnlocked(time.Until(deadline))
	return nil
}

// Deny the auth callout subjects for a client in an auth callout account.
// Lock should be held.
func (c *client) denyAuthCalloutSubjects(authUser bool) {
	// Auth users receive the requests and reply to them, but must not send requests.
	if authUser {
		c.mergeDenyPermissions(pub, []string{AuthCalloutSubject, AuthReauthSubject})
		return
	}
	// Callout users must not see or answer other users' requests and replies.
	c.mergeDenyPermissions(both, []string{AuthCalloutSubject, AuthReauthSubject, authCalloutReplySubjects})
}

// Fill in client information for the request.
// Lock should be held.
func (c *client) fillClientInfo(ci *jwt.ClientInformation) {
	if c == nil || (c.kind != CLIENT && c.kind != LEAF && c.kind != JETSTREAM && c.kind != ACCOUNT) {
		return
	}

	// Do it this way to fail to compile if fields are added to jwt.ClientInformation.
	*ci = jwt.ClientInformation{
		Host:    c.host,
		ID:      c.cid,
		User:    c.getRawAuthUser(),
		Name:    c.opts.Name,
		Tags:    c.tags,
		NameTag: c.nameTag,
		Kind:    c.kindString(),
		Type:    c.clientTypeString(),
		MQTT:    c.getMQTTClientID(),
	}
}

// Fill in client options.
// Lock should be held.
func (c *client) fillConnectOpts(opts *jwt.ConnectOptions, ujwt string) {
	if c == nil || (c.kind != CLIENT && c.kind != LEAF && c.kind != JETSTREAM && c.kind != ACCOUNT) {
		return
	}

	o := c.opts
	if ujwt == _EMPTY_ {
		// The caller may supply a reconstructed JWT that should be sent to auth
		// callout without storing it in c.opts.JWT. If not, fall back to the client
		// option as before.
		ujwt = o.JWT
	}

	// Do it this way to fail to compile if fields are added to jwt.ClientInformation.
	*opts = jwt.ConnectOptions{
		JWT:         ujwt,
		Nkey:        o.Nkey,
		SignedNonce: o.Sig,
		Token:       o.Token,
		Username:    o.Username,
		Password:    o.Password,
		Name:        o.Name,
		Lang:        o.Lang,
		Version:     o.Version,
		Protocol:    o.Protocol,
	}
}
