// SPDX-FileCopyrightText: 2026 Authelia
//
// SPDX-License-Identifier: Apache-2.0

package handlers

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/valyala/fasthttp"

	"github.com/authelia/authelia/v4/internal/identity"
	"github.com/authelia/authelia/v4/internal/logging"
	"github.com/authelia/authelia/v4/internal/middlewares"
	"github.com/authelia/authelia/v4/internal/model"
	"github.com/authelia/authelia/v4/internal/oidc"
	"github.com/authelia/authelia/v4/internal/session"
)

// ExternalIdentityBackChannelLogoutPOST is the OpenID Connect Back-Channel Logout 1.0 endpoint of the external identity
// providers. The request is from the external provider rather than the user, so it has no session or CSRF token, and the
// Logout Token is all that authenticates it. A status of 503 rather than 400 tells the provider the same request may
// succeed later.
func ExternalIdentityBackChannelLogoutPOST(ctx *middlewares.AutheliaCtx) {
	parameters, err := externalIdentityBackChannelLogoutParameters(ctx)
	if err == nil {
		err = ctx.Providers.ExternalIdentity.BackChannelLogout(ctx, parameters, func(_ context.Context, provider identity.Provider, logout identity.BackChannelLogout) error {
			return handleExternalIdentityBackChannelLogout(ctx, provider, logout)
		})
	}

	switch {
	case err == nil:
		ctx.SetStatusCode(fasthttp.StatusOK)
	case errors.Is(err, identity.ErrLogoutTokenInvalid):
		ctx.GetLogger().WithError(err).Error(logFmtErrExternalIdentityBackChannelLogout)

		ctx.SetStatusCode(fasthttp.StatusBadRequest)
	default:
		ctx.GetLogger().WithError(err).Error(logFmtErrExternalIdentityBackChannelLogout)

		ctx.SetStatusCode(fasthttp.StatusServiceUnavailable)
	}
}

func externalIdentityBackChannelLogoutParameters(ctx *middlewares.AutheliaCtx) (parameters url.Values, err error) {
	contentType, _, _ := bytes.Cut(ctx.Request.Header.ContentType(), []byte(";"))

	if !bytes.EqualFold(bytes.TrimSpace(contentType), []byte("application/x-www-form-urlencoded")) {
		return nil, fmt.Errorf("%w: the content type of the request isn't 'application/x-www-form-urlencoded'", identity.ErrLogoutTokenInvalid)
	}

	// The error is not included as it may quote the token.
	if parameters, err = url.ParseQuery(string(ctx.PostBody())); err != nil {
		return nil, fmt.Errorf("%w: the request can't be parsed", identity.ErrLogoutTokenInvalid)
	}

	return parameters, nil
}

// handleExternalIdentityBackChannelLogout ends the sessions which were established by the external identity the logout is
// about, and the OpenID Connect 1.0 sessions of the clients which used them. The logout is recorded first so that a sign in
// which hasn't saved its session yet finds it afterwards. The record of a session is only removed once everything has
// ended, so that a request the provider sends again after a failure ends the rest.
func handleExternalIdentityBackChannelLogout(ctx *middlewares.AutheliaCtx, provider identity.Provider, logout identity.BackChannelLogout) (err error) {
	record := model.NewExternalIdentityLogout(identity.ProtocolOAuth2, logout.Issuer, logout.Subject, logout.SessionID, ctx.GetClock().Now(), lifespanExternalIdentityLogout)

	if err = ctx.Providers.StorageProvider.SaveExternalIdentityLogout(ctx, record); err != nil {
		return err
	}

	sessions, err := ctx.Providers.StorageProvider.LoadExternalIdentitySessionsByLogout(ctx, record)
	if err != nil {
		return err
	}

	var (
		errs  []error
		ended int
	)

	for _, s := range sessions {
		if _, err = endExternalIdentitySession(ctx, s, logoutTriggerExternalIdentity); err != nil {
			errs = append(errs, err)

			continue
		}

		ended++
	}

	ctx.GetLogger().WithFields(map[string]any{"provider": provider.ID(), "sessions": ended}).Info("The external identity provider reported a logout and the sessions it's about have been ended")

	return errors.Join(errs...)
}

func endExternalIdentitySession(ctx *middlewares.AutheliaCtx, record model.ExternalIdentitySession, trigger string) (ended []model.OAuth2SessionEnded, err error) {
	username, err := ctx.Providers.Session.DestroyByPublicID(ctx, record.SessionIssuer, record.PublicID)
	if err != nil {
		return nil, err
	}

	if username != "" {
		ctx.GetLogger().WithFields(map[string]any{logging.FieldUsername: username, "trigger": trigger, "provider": record.Provider}).Info("User has logged out")
	}

	if logout := newUserLogout(ctx); logout.OpenIDConnect {
		var errs []error

		ended, errs = logout.EndSession(ctx, record.SessionIssuer, record.PublicID)

		// The refresh tokens of a session which has ended are revoked again by the collector, so only a session which hasn't
		// ended is a failure.
		if oidc.HasEndSessionError(errs, oidc.EndSessionStepLoad, oidc.EndSessionStepEnd) {
			return ended, errors.Join(errs...)
		}

		logoutLogOpenIDConnectErrors(ctx, username, errs)
	}

	return ended, ctx.Providers.StorageProvider.DeleteExternalIdentitySession(ctx, record.ID)
}

// endUnlinkedExternalIdentitySessions ends the sessions which were established by the external identity of a link which was
// removed, except the session with the given public identifier. As with a logout at the provider it's recorded first, so that
// a sign in which found the link before it was removed is refused.
func endUnlinkedExternalIdentitySessions(ctx *middlewares.AutheliaCtx, link *model.ExternalIdentityLink, publicID string) (err error) {
	// The values of the link can't be trusted, so what they identify may be the sessions of another user.
	if !link.SignatureValid {
		return errors.New("the signature of the link is not valid so the sessions it established can't be determined")
	}

	record := model.NewExternalIdentityLogout(link.Protocol, link.Issuer, link.Subject, "", ctx.GetClock().Now(), lifespanExternalIdentityLogout)

	var errs []error

	// The sessions which already exist are ended even when this fails.
	if err = ctx.Providers.StorageProvider.SaveExternalIdentityLogout(ctx, record); err != nil {
		errs = append(errs, err)
	}

	sessions, err := ctx.Providers.StorageProvider.LoadExternalIdentitySessionsByLogout(ctx, record)
	if err != nil {
		return errors.Join(append(errs, err)...)
	}

	for _, s := range sessions {
		if s.PublicID == publicID {
			continue
		}

		if _, err = endExternalIdentitySession(ctx, s, logoutTriggerExternalIdentityUnlinked); err != nil {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

// recordExternalIdentitySession records which external identity established the session so a logout at the provider, or
// removing the link, can end it. The session is ended again when either happened while the sign in was in progress.
func recordExternalIdentitySession(ctx *middlewares.AutheliaCtx, strategy session.Strategy, provider identity.Provider, claims *identity.IdentityClaims, publicID string, started time.Time) (err error) {
	record := model.NewExternalIdentitySession(model.ExternalIdentitySession{
		SessionIssuer: strategy.GetIssuer(),
		PublicID:      publicID,
		Protocol:      provider.Protocol(),
		Provider:      provider.ID(),
		ClientID:      claims.ClientID,
		Issuer:        claims.Issuer,
		Subject:       claims.Subject,
		SessionID:     claims.SessionID,
		SessionState:  claims.SessionState,
		IDToken:       []byte(claims.IDToken),
		CreatedAt:     ctx.GetClock().Now(),
	})

	if err = ctx.Providers.StorageProvider.SaveExternalIdentitySession(ctx, record); err != nil {
		return err
	}

	logouts, err := ctx.Providers.StorageProvider.LoadExternalIdentityLogoutsBySession(ctx, record)
	if err != nil {
		return err
	}

	for _, logout := range logouts {
		if logout.IncludesSignIn(record, started, ctx.GetClock().Now()) {
			return errExternalIdentityLoggedOut
		}
	}

	return nil
}
