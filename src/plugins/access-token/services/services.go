package services

import (
	"context"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	authint "github.com/better-go-auth/goauth/src/app/services/interfaces"
	autherr "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/common/interfaces"
	"github.com/better-go-auth/goauth/src/plugins"
	accesstokenconfig "github.com/better-go-auth/goauth/src/plugins/access-token/config"
	accTokInterfaces "github.com/better-go-auth/goauth/src/plugins/access-token/services/interfaces"
	"github.com/better-go-auth/goauth/src/providers"
	"github.com/better-go-auth/goauth/src/providers/authcrypto"
)

// AuthService implements IAccessTokenAuthService for legacy JWT/token authentication.
type AuthService struct {
	Config   *accesstokenconfig.SessionGoAuth
	Provider *providers.IProviderS
	// services
	VSvc        accTokInterfaces.IVerificationService
	SesSvc      *SessionService
	coreAuthSvc authint.IAuthService
	// repos
	UserRepo    repo_interfaces.IUserRepo
	AccountRepo repo_interfaces.IOAuthAccountRepo
	SessionRepo repo_interfaces.ISessionRepo
	// hooks & txn
	TxMgr interfaces.ITransactionManager
	Hooks plugins.HookRegistry
	// Passwords hashes/verifies passwords; nil means legacy bcrypt.
	Passwords *authcrypto.Passwords
	// MinPasswordLength / MaxPasswordLength bound /signup passwords; the plugin copies them from the core
	// EmailAndPassword config (0 means the better-auth defaults 8 and 128).
	MinPasswordLength int
	MaxPasswordLength int
	// Meta returns the request metadata (IP address, user agent) stored on the session /login creates.
	// The plugin sets it from the core config (Advanced.IPAddress); nil stores none.
	Meta func(ctx context.Context) authint.SessionMeta
}

var _ accTokInterfaces.IAccessTokenAuthService = (*AuthService)(nil)

// NewAuthService creates a new AuthService for the access-token plugin.
func NewAuthService(
	conf *accesstokenconfig.SessionGoAuth,
	coreAuthSvc authint.IAuthService,
	vSvc accTokInterfaces.IVerificationService,
	sSvc *SessionService,
	authRepos repo_interfaces.IAuthRepos,
	txMgr interfaces.ITransactionManager,
	passwords *authcrypto.Passwords,
	hooks ...plugins.HookRegistry,
) *AuthService {
	var h plugins.HookRegistry
	if len(hooks) > 0 {
		h = hooks[0]
	}
	return &AuthService{
		Config:      conf,
		VSvc:        vSvc,
		SesSvc:      sSvc,
		UserRepo:    authRepos,
		AccountRepo: authRepos,
		SessionRepo: authRepos,
		TxMgr:       txMgr,
		Passwords:   passwords,
		Hooks:       h,
		coreAuthSvc: coreAuthSvc,
	}
}

// isNotFound delegates to autherr.IsNotFound, the shared status-based check.
func isNotFound(err error) bool {
	return autherr.IsNotFound(err)
}

// acceptNotFound turns a repository "not found" into (nil, nil), so callers can write
// `if user == nil` instead of checking the error kind. Any other error is returned unchanged.
func acceptNotFound[T any](v *T, err error) (*T, error) {
	if err != nil {
		if isNotFound(err) {
			return nil, nil
		}
		return nil, err
	}
	return v, nil
}
