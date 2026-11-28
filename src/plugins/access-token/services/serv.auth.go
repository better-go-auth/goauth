// Package services implements the access-token (legacy JWT) authentication services,
// ported from src/app/core/auth, src/app/core/session, src/app/core/profile, and src/app/core/verification.
package services

import (
	"context"
	"fmt"
	"strings"
	"time"

	authint "github.com/better-go-auth/goauth/src/app/services/interfaces"
	svcint "github.com/better-go-auth/goauth/src/app/services/interfaces"
	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	errors "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/common/dtos"
	"github.com/better-go-auth/goauth/src/common/util"
	"github.com/better-go-auth/goauth/src/config"
	"github.com/better-go-auth/goauth/src/models"
	model_dtos "github.com/better-go-auth/goauth/src/models/dtos"
	modeldtos "github.com/better-go-auth/goauth/src/models/dtos"
	"github.com/better-go-auth/goauth/src/models/enums"
	"github.com/better-go-auth/goauth/src/plugins"
	accesstokendtos "github.com/better-go-auth/goauth/src/plugins/access-token/dtos"
	accTokInterfaces "github.com/better-go-auth/goauth/src/plugins/access-token/services/interfaces"
)

// validEmail accepts only a bare address ("a@b.co"), rejecting display-name forms like "Bob <a@b.co>"
// (same rule as core sign-up).
// It delegates to util.ValidEmail, the shared implementation.
func validEmail(email string) bool {
	return util.ValidEmail(email)
}

// validateRegisterInput checks a /signup body like core sign-up does: a bare email address and a password
// within EmailAndPassword.MinPasswordLength..MaxPasswordLength (default 8..128).
func (aus *AuthService) validateRegisterInput(input accesstokendtos.RegisterClientInput) error {
	// Step 1: the email must be a bare address
	if !validEmail(input.Email) {
		return autherr.ErrInvalidEmail
	}
	// Step 2: the password must be set and within the configured bounds
	if input.Password == "" {
		return autherr.ErrInvalidPassword
	}
	minLen, maxLen := aus.MinPasswordLength, aus.MaxPasswordLength
	if minLen <= 0 {
		minLen = 8
	}
	if maxLen <= 0 {
		maxLen = 128
	}
	if len(input.Password) < minLen {
		return autherr.ErrPasswordTooShort
	}
	if len(input.Password) > maxLen {
		return autherr.ErrPasswordTooLong
	}
	return nil
}

// RegisterWithEmail (acc-01) , [AccountStatus], set(pwd,)
func (aus *AuthService) RegisterWithEmail(ctx context.Context, input accesstokendtos.RegisterClientInput) (*svcint.SignUpResult, error) {
	// Step 1: validate the input (HTTP callers are also checked by Huma; Go callers only here)
	if err := aus.validateRegisterInput(input); err != nil {
		return nil, err
	}
	// Step 2: store emails lower-cased, as core sign-up does (sign-in looks them up lower-cased)
	input.Email = strings.ToLower(input.Email)
	// Step 3: an absent avatar is stored as NULL, not ""
	var image *string
	if input.Avatar != "" {
		avatar := input.Avatar
		image = &avatar
	}

	// Step 4: create the user and its credential account in one transaction
	var res *svcint.SignUpResult
	var created *models.User
	err := aus.TxMgr.Transaction(ctx, func(txCtx context.Context) error {
		existing, err := acceptNotFound(aus.UserRepo.FindUserByEmail(txCtx, input.Email))
		if err != nil {
			return err
		}
		if existing != nil {
			// hash anyway so both branches take the same time
			_, _ = aus.Passwords.Hash(input.Password)
			// generate clone user
			now := time.Now().UTC()
			res = &svcint.SignUpResult{User: modeldtos.UserResponse{
				ID: models.NewID(), Name: input.FirstName, Email: input.Email, Image: image,
				CreatedAt: modeldtos.Time(now), UpdatedAt: modeldtos.Time(now),
			}}
			// todo: add on existing user signup function here
			return nil

		}

		// new user: hash with the configured hasher (scrypt in compat mode)
		hash, err := aus.Passwords.Hash(input.Password)
		if err != nil {
			return err
		}
		u := &models.User{Base: models.Base{ID: models.NewID()}}
		u.Name, u.Email, u.Image, u.Role = input.FirstName, input.Email, image, enums.User
		u.FirstName, u.LastName = input.FirstName, input.LastName
		// u.AccountStatus = enums.AccountPendingVerification
		if created, err = aus.UserRepo.CreateUser(txCtx, u); err != nil {
			return autherr.ErrFailedToCreateUser
		}
		// better-auth keeps passwords on a "credential" account whose accountId is the user id, not on the user row
		_, err = aus.AccountRepo.CreateAccount(txCtx, &models.Account{
			Base:       models.Base{ID: models.NewID()},
			UserID:     created.ID,
			ProviderID: models.ProvCredential,
			AccountID:  created.ID,
			Password:   &hash,
		})
		if err != nil {
			return autherr.ErrFailedToCreateUser
		}

		_, err = aus.VSvc.SendVerification(txCtx, input.Email, models.PurposeEmailVerification, &accTokInterfaces.VerOpt{UserId: created.ID})
		if err != nil {
			// todo: maybe we skip this error
			return err
		}
		if aus.Hooks != nil {
			if err := aus.Hooks.TriggerAfterUserCreate(txCtx, created); err != nil {
				return fmt.Errorf("authsvc: after user create hook: %w", err)
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	// duplicate email handled generically: return the fake user, no email, no session
	if res != nil {
		return res, nil
	}

	return &svcint.SignUpResult{User: modeldtos.UserFromModel(created)}, nil
}

// LoginSignInPath is the AfterSignIn path /login reports to the sign-in interceptors. /login is an
// email + password sign-in, so it uses core's "/sign-in/email": the two-factor plugin (and any other plugin
// that guards credential sign-ins) then applies exactly the rules it applies to core sign-in.
const LoginSignInPath = "/sign-in/email"

// Login (acc-03) [companyId, Role, Password]
//
// Security: like core POST /sign-in/email, the AfterSignIn interceptors run before any credential is issued.
// When one replaces the response (two-factor's {"twoFactorRedirect": true, "twoFactorMethods": [...]}), Login
// issues no JWT pair: it revokes the session the sign-in created and returns the challenge in
// TokenResponse.Challenge (AuthTokens nil). The Huma handler turns that into the challenge response.
func (aus *AuthService) Login(ctx context.Context, input accesstokendtos.LoginData) (dtos.GResp[accesstokendtos.TokenResponse], error) {
	if aus.coreAuthSvc == nil {
		return dtos.InternalErrMS[accesstokendtos.TokenResponse]("core auth service not available"), fmt.Errorf("core auth service not available")
	}
	// 1. Delegate verification, password check, rehash, bans, and session creation to core auth
	//    (the session records the client IP and user agent, like core sign-in)
	signInResult, err := aus.coreAuthSvc.SignInEmail(ctx, model_dtos.SignInEmailInput{
		Email:    input.LoginInfo,
		Password: input.Password,
	}, aus.sessionMeta(ctx))
	if err != nil {
		return dtos.BadReqC[accesstokendtos.TokenResponse](errors.EmailOrPassword), err
	}

	if signInResult == nil || signInResult.Session == nil {
		return dtos.BadReqC[accesstokendtos.TokenResponse](errors.EmailOrPassword), errors.EmailOrPasswordErr
	}

	// 2. Run the AfterSignIn interceptors (two-factor) exactly like core sign-in does
	var challenge *plugins.SignInChallenge
	if aus.Hooks != nil {
		challenge, err = aus.Hooks.TriggerAfterSignIn(ctx, plugins.SignInEvent{
			Path:         LoginSignInPath,
			Session:      signInResult.Session,
			DontRemember: signInResult.DontRemember,
			Request:      config.GetHTTPRequest(ctx),
		})
		if err != nil {
			// fail closed: the half-finished sign-in must not leave a usable session behind
			aus.revokeLoginSession(ctx, signInResult.Session)
			return dtos.InternalErrMS[accesstokendtos.TokenResponse]("sign-in interceptor failed"), err
		}
	}

	// 3. A challenge replaces the sign-in: no tokens, and the temporary session is revoked
	if challenge.Replaces() {
		aus.revokeLoginSession(ctx, signInResult.Session)
		return dtos.SuccessOkCode(accesstokendtos.TokenResponse{Challenge: challenge}, errors.Success, 0), nil
	}

	// 4. Access Token Plugin Duty: Issue JWT Access Token + Refresh Token
	tokens, err := aus.SesSvc.Tokens(&signInResult.Session.Session, signInResult.User.Role)
	if err != nil {
		return dtos.InternalErrMS[accesstokendtos.TokenResponse](err.Error()), err
	}
	// index sid -> token right away, so revoking by session id works in every storage layout
	// (with secondary storage only there is no session row to look the id up in)
	aus.SesSvc.setSidIndex(ctx, signInResult.Session.Session.ID, signInResult.Session.Session.Token, time.Time(signInResult.Session.Session.ExpiresAt))

	// 5. The tokens, plus any cookies an interceptor let through (e.g. a rotated trust_device cookie)
	return dtos.SuccessCreated(accesstokendtos.TokenResponse{
		AuthTokens: tokens,
		UserData:   signInResult.User,
		Challenge:  challenge,
	}, 1), nil
}

// sessionMeta returns the IP address and user agent for the session /login creates (empty outside HTTP).
func (aus *AuthService) sessionMeta(ctx context.Context) authint.SessionMeta {
	if aus.Meta == nil {
		return authint.SessionMeta{}
	}
	return aus.Meta(ctx)
}

// revokeLoginSession revokes the session a /login sign-in created when it must not be used (a sign-in
// challenge replaced it, or an interceptor failed). The two-factor interceptor already deletes it; this is
// idempotent and also blacklists the session id, so no access JWT for it can ever be accepted.
func (aus *AuthService) revokeLoginSession(ctx context.Context, sw *model_dtos.SessionWithUser) {
	// Step 1: nothing to revoke
	if sw == nil || aus.SesSvc == nil {
		return
	}
	// Step 2: delete it from every store (a missing session is fine: the interceptor may have deleted it)
	if aus.SesSvc.Mgr != nil && sw.Session.Token != "" {
		_ = aus.SesSvc.Mgr.Delete(ctx, sw.Session.Token)
	}
	// Step 3: drop the sid index and blacklist the id
	if sw.Session.ID != "" {
		aus.SesSvc.deleteSidIndex(ctx, sw.Session.ID)
		_ = aus.SesSvc.BlacklistSession(ctx, sw.Session.ID)
	}
}

// ResetToken (acc-04) exchanges a refresh token (the session token) for new tokens.
func (aus *AuthService) ResetToken(ctx context.Context, refreshToken string) (dtos.GResp[accesstokendtos.TokenResponse], error) {
	// 1. check that the refresh token is not an access token JWT (3 segments)
	if strings.Count(refreshToken, ".") == 2 {
		return dtos.BadReqC[accesstokendtos.TokenResponse](errors.InvalidToken), errors.InvalidTokenError
	}

	// 2. the refresh token must name a live session
	session, err := aus.SesSvc.FindByRefreshToken(ctx, refreshToken)
	if err != nil || session == nil {
		return dtos.BadReqC[accesstokendtos.TokenResponse](errors.InvalidToken), errors.InvalidTokenError
	}

	// 3. get the user
	usr, err := aus.UserRepo.FindUserByID(ctx, session.UserID)
	if err != nil || usr == nil {
		return dtos.BadReqC[accesstokendtos.TokenResponse](errors.DataNotFound), errors.UserNotFoundError
	}

	// 4. the user must still be allowed to sign in
	if usr.Banned && (usr.BanExpires == nil || usr.BanExpires.After(time.Now())) {
		_ = aus.SesSvc.DeleteSessionOf(ctx, session.ID, session.Token, session.UserID)
		return dtos.BadReqM[accesstokendtos.TokenResponse](errors.ErrUserBanned.Message), errors.ErrUserBanned
	}

	// 5. slide the session, rotate the refresh token (if configured) and sign a new access token
	tokens, err := aus.SesSvc.RefreshTokens(ctx, session, usr.Role.S())
	if err != nil {
		return dtos.BadReqC[accesstokendtos.TokenResponse](errors.InvalidToken), errors.InvalidTokenError
	}

	return dtos.SuccessCreated(accesstokendtos.TokenResponse{
		AuthTokens: tokens,
		UserData:   model_dtos.UserFromModel(usr),
	}, 1), nil
}

// Logout revokes the session behind the refresh token.
func (aus *AuthService) Logout(ctx context.Context, refreshToken string) (dtos.GResp[bool], error) {
	// 1. check that the refresh token is not an access token JWT (3 segments)
	if strings.Count(refreshToken, ".") == 2 {
		return dtos.BadReqC[bool](errors.InvalidToken), errors.InvalidTokenError
	}

	// 2. lookup live session by refresh token
	session, err := aus.SesSvc.FindByRefreshToken(ctx, refreshToken)
	if err != nil || session == nil {
		return dtos.BadReqC[bool](errors.InvalidToken), errors.InvalidTokenError
	}

	// 3. delete session from storage and database
	if err := aus.SesSvc.DeleteSessionOf(ctx, session.ID, session.Token, session.UserID); err != nil {
		return dtos.InternalErrMS[bool](err.Error()), err
	}
	return dtos.SuccessCreated(true, 1), nil
}
