// Package memory is an in-memory implementation of the auth repositories, for tests and examples.
package memory

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/better-go-auth/goauth/src/app/repository/repo_interfaces"
	loc_errors "github.com/better-go-auth/goauth/src/common/autherr"
	"github.com/better-go-auth/goauth/src/common/dtos"
	"github.com/better-go-auth/goauth/src/models"
)

// Repos implements repo_interfaces.IAuthRepos in memory. It is safe for concurrent use.
type Repos struct {
	mu            sync.RWMutex
	users         map[string]*models.User
	sessions      map[string]*models.Session
	accounts      map[string]*models.Account
	verifications map[string]*models.Verification
}

var _ repo_interfaces.IAuthRepos = (*Repos)(nil)

// New returns empty in-memory repositories.
func New() *Repos {
	return &Repos{
		users:         map[string]*models.User{},
		sessions:      map[string]*models.Session{},
		accounts:      map[string]*models.Account{},
		verifications: map[string]*models.Verification{},
	}
}

func notFound(what string) error { return loc_errors.NotFoundErr("memory: " + what + " not found") }

func stamp(b *models.Base) {
	now := time.Now().UTC()
	if b.ID == "" {
		b.ID = models.NewID()
	}
	if b.CreatedAt.IsZero() {
		b.CreatedAt = now
	}
	b.UpdatedAt = now
}

// ─── Users ───────────────────────────────────────────────────────────────────

func (r *Repos) CreateUser(_ context.Context, user *models.User) (*models.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if user.Name == "" {
		user.Name = user.DisplayNameOrFull()
	}
	user.Email = strings.ToLower(strings.TrimSpace(user.Email))
	if user.Email == "" {
		return nil, errors.New("memory: user email is required")
	}
	for _, u := range r.users {
		if u.Email == user.Email {
			return nil, errors.New("memory: user email already exists")
		}
	}
	if r.phoneTaken(user.PhoneNumber, "") {
		return nil, errors.New("memory: user phone number already exists")
	}
	if r.usernameTaken(user.Username, "") {
		return nil, fmt.Errorf("memory: username already exists: %w", loc_errors.ErrUsernameTaken)
	}
	stamp(&user.Base)
	c := *user
	r.users[c.ID] = &c
	return user, nil
}

func (r *Repos) liveUser(id string) (*models.User, bool) {
	u, ok := r.users[id]
	if !ok || u.DeletedAt != nil {
		return nil, false
	}
	return u, true
}

func (r *Repos) FindUserByID(_ context.Context, id string) (*models.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if u, ok := r.liveUser(id); ok {
		c := *u
		return &c, nil
	}
	return nil, notFound("user")
}

func (r *Repos) FindUserByEmail(_ context.Context, email string) (*models.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.users {
		if u.DeletedAt == nil && email != "" && strings.EqualFold(u.Email, email) {
			c := *u
			return &c, nil
		}
	}
	return nil, notFound("user")
}

// FindUserByPhoneNumber returns the live user owning phoneNumber.
func (r *Repos) FindUserByPhoneNumber(_ context.Context, phoneNumber string) (*models.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.users {
		if u.DeletedAt == nil && phoneNumber != "" && u.PhoneNumber != nil && *u.PhoneNumber == phoneNumber {
			c := *u
			return &c, nil
		}
	}
	return nil, notFound("user")
}

// FindUserByUsername returns the live user owning username (exact match).
func (r *Repos) FindUserByUsername(_ context.Context, username string) (*models.User, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, u := range r.users {
		if u.DeletedAt == nil && username != "" && u.Username != nil && *u.Username == username {
			c := *u
			return &c, nil
		}
	}
	return nil, notFound("user")
}

// usernameTaken reports whether another live user already owns username (unique like the GORM column).
func (r *Repos) usernameTaken(username *string, exceptID string) bool {
	if username == nil {
		return false
	}
	for id, u := range r.users {
		if id != exceptID && u.DeletedAt == nil && u.Username != nil && *u.Username == *username {
			return true
		}
	}
	return false
}

// phoneTaken reports whether another live user already owns phone (unique like the GORM column).
func (r *Repos) phoneTaken(phone *string, exceptID string) bool {
	if phone == nil || *phone == "" {
		return false
	}
	for id, u := range r.users {
		if id != exceptID && u.DeletedAt == nil && u.PhoneNumber != nil && *u.PhoneNumber == *phone {
			return true
		}
	}
	return false
}

func (r *Repos) UpdateUser(_ context.Context, id string, data map[string]interface{}) (*models.User, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.liveUser(id)
	if !ok {
		return nil, notFound("user")
	}
	next := *u
	if err := applyUpdates(&next, data); err != nil {
		return nil, err
	}
	next.Email = strings.ToLower(strings.TrimSpace(next.Email))
	// the email stays unique and non-empty (CreateUser's rules, like the GORM unique index)
	if next.Email == "" {
		return nil, errors.New("memory: user email is required")
	}
	for oid, other := range r.users {
		if oid != id && other.Email == next.Email {
			return nil, errors.New("memory: user email already exists")
		}
	}
	if r.phoneTaken(next.PhoneNumber, id) {
		return nil, errors.New("memory: user phone number already exists")
	}
	if r.usernameTaken(next.Username, id) {
		return nil, fmt.Errorf("memory: username already exists: %w", loc_errors.ErrUsernameTaken)
	}
	next.UpdatedAt = time.Now().UTC()
	r.users[id] = &next
	c := next
	return &c, nil
}

// DeleteUser removes the user, their sessions and their accounts (better-auth's cascade).
func (r *Repos) DeleteUser(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	if id == "" {
		return nil
	}
	// Step 1: sessions of the user and sessions the user impersonates
	for sid, s := range r.sessions {
		if s.UserID == id || (s.ImpersonatedBy != nil && *s.ImpersonatedBy == id) {
			delete(r.sessions, sid)
		}
	}
	// Step 2: linked accounts
	for aid, a := range r.accounts {
		if a.UserID == id {
			delete(r.accounts, aid)
		}
	}
	// Step 3: the user
	delete(r.users, id)
	return nil
}

// SoftDeleteUser keeps the user as a tombstone (deletedAt, anonymized email, released unique fields).
func (r *Repos) SoftDeleteUser(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	u, ok := r.liveUser(id)
	if !ok {
		// an unknown or already deleted user is not found, like the GORM repository
		return notFound("user")
	}
	now := time.Now().UTC()
	u.DeletedAt = &now
	u.Email = models.AnonymizeEmail(id, now)
	// release the unique phone number so it can be registered again
	u.PhoneNumber = nil
	// release the unique username too (username plugin)
	u.Username = nil
	return nil
}

func (r *Repos) ListUsers(_ context.Context, filter repo_interfaces.UserFilter, pagi dtos.PaginationInput) ([]models.User, int64, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var searchField string
	if filter.SearchField != nil && filter.SearchValue != nil {
		f, ok := repo_interfaces.UserListField(*filter.SearchField)
		if !ok {
			return nil, 0, errors.New("memory: invalid search field")
		}
		searchField = f
	}
	sortBy := "CreatedAt"
	if pagi.SortBy != "" {
		f, ok := repo_interfaces.UserListField(pagi.SortBy)
		if !ok {
			return nil, 0, errors.New("memory: invalid sort field")
		}
		sortBy = f
	}

	var out []models.User
	for _, u := range r.users {
		if u.DeletedAt != nil {
			continue
		}
		if filter.Email != nil && !containsFold(u.Email, *filter.Email) {
			continue
		}
		if filter.Role != nil && string(u.Role) != *filter.Role {
			continue
		}
		if filter.Banned != nil && u.Banned != *filter.Banned {
			continue
		}
		if searchField != "" && !containsFold(fmt.Sprint(fieldValue(u, searchField)), *filter.SearchValue) {
			continue
		}
		out = append(out, *u)
	}
	desc := strings.ToLower(pagi.SortDir) != "asc"
	sort.SliceStable(out, func(i, j int) bool {
		less := lessValue(fieldValue(&out[i], sortBy), fieldValue(&out[j], sortBy))
		if desc {
			return lessValue(fieldValue(&out[j], sortBy), fieldValue(&out[i], sortBy))
		}
		return less
	})
	limit := 20
	if pagi.Limit > 0 {
		limit = pagi.Limit
	}
	return page(out, pagi.Page, limit), int64(len(out)), nil
}

// ─── Sessions ────────────────────────────────────────────────────────────────

func (r *Repos) CreateSession(_ context.Context, session *models.Session) (*models.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.createSessionLocked(session)
}

// createSessionLocked stores a copy of session; the caller holds r.mu.
func (r *Repos) createSessionLocked(session *models.Session) (*models.Session, error) {
	if err := r.checkToken(session); err != nil {
		return nil, err
	}
	stamp(&session.Base)
	c := *session
	r.sessions[c.ID] = &c
	return session, nil
}

func (r *Repos) checkToken(session *models.Session) error {
	if session.Token == "" {
		return errors.New("memory: session token is required")
	}
	for id, s := range r.sessions {
		if s.Token == session.Token && id != session.ID {
			return errors.New("memory: session token already exists")
		}
	}
	return nil
}

// UpsertSession updates the session with the same ID or creates it. The whole check-and-write runs under
// one lock, so two concurrent upserts cannot both take the "create" branch, and the returned value is a
// copy of the stored row (not the caller's pointer).
func (r *Repos) UpsertSession(_ context.Context, session *models.Session) (*models.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// Step 1: no such session yet → create it
	existing, ok := r.sessions[session.ID]
	if !ok || session.ID == "" {
		return r.createSessionLocked(session)
	}
	// Step 2: the token must stay unique
	if err := r.checkToken(session); err != nil {
		return nil, err
	}
	// Step 3: update the mutable fields of the stored row and return a copy of it
	existing.Token = session.Token
	existing.DeviceToken = session.DeviceToken
	existing.ActiveOrganizationID = session.ActiveOrganizationID
	existing.ActiveOrganizationRole = session.ActiveOrganizationRole
	existing.ActiveOrganizationType = session.ActiveOrganizationType
	existing.ExpiresAt = session.ExpiresAt
	existing.UpdatedAt = time.Now().UTC()
	c := *existing
	return &c, nil
}

func (r *Repos) FindSessionByID(_ context.Context, id string) (*models.Session, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if s, ok := r.sessions[id]; ok {
		c := *s
		return &c, nil
	}
	return nil, notFound("session")
}

func (r *Repos) FindSession(_ context.Context, token string) (*models.Session, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	for _, s := range r.sessions {
		if token != "" && s.Token == token {
			c := *s
			return &c, nil
		}
	}
	return nil, notFound("session")
}

func (r *Repos) UpdateSession(_ context.Context, id string, data map[string]interface{}) (*models.Session, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.sessions[id]
	if !ok {
		return nil, notFound("session")
	}
	next := *s
	if err := applyUpdates(&next, data); err != nil {
		return nil, err
	}
	if _, set := data["UpdatedAt"]; !set {
		next.UpdatedAt = time.Now().UTC()
	}
	r.sessions[id] = &next
	c := next
	return &c, nil
}

func (r *Repos) DeleteSessionByID(_ context.Context, id string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.sessions, id)
	return nil
}

func (r *Repos) DeleteSession(_ context.Context, token string) error {
	return r.deleteSessionsWhere(func(s *models.Session) bool { return token != "" && s.Token == token })
}

func (r *Repos) DeleteUserSessions(_ context.Context, userID string) error {
	return r.deleteSessionsWhere(func(s *models.Session) bool { return userID != "" && s.UserID == userID })
}

func (r *Repos) DeleteExpiredSessions(_ context.Context) error {
	now := time.Now().UTC()
	return r.deleteSessionsWhere(func(s *models.Session) bool { return s.ExpiresAt.Before(now) })
}

func (r *Repos) deleteSessionsWhere(match func(*models.Session) bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, s := range r.sessions {
		if match(s) {
			delete(r.sessions, id)
		}
	}
	return nil
}

func (r *Repos) ListSessions(_ context.Context, userID string) ([]models.Session, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []models.Session{}
	for _, s := range r.sessions {
		if userID != "" && s.UserID == userID {
			out = append(out, *s)
		}
	}
	return out, nil
}

func (r *Repos) QuerySessions(_ context.Context, filter models.SessionFilter, pagi dtos.PaginationInput) ([]models.Session, int64, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []models.Session
	for _, s := range r.sessions {
		if filter.UserId != "" && s.UserID != filter.UserId {
			continue
		}
		if filter.ID != "" && s.ID != filter.ID {
			continue
		}
		out = append(out, *s)
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt.Before(out[j].CreatedAt) })
	limit := 10
	if pagi.Limit > 0 {
		limit = pagi.Limit
	}
	return page(out, pagi.Page, limit), int64(len(out)), nil
}

// ─── Accounts ────────────────────────────────────────────────────────────────

func (r *Repos) CreateAccount(_ context.Context, account *models.Account) (*models.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// (providerId, accountId) is unique, like the GORM idx_provider_account index
	for _, a := range r.accounts {
		if a.ProviderID == account.ProviderID && a.AccountID == account.AccountID {
			return nil, errors.New("memory: account already exists for this provider")
		}
	}
	stamp(&account.Base)
	c := *account
	r.accounts[c.ID] = &c
	return account, nil
}

// findAccount returns the oldest account matching match (deterministic when a user linked several
// accounts of one provider).
func (r *Repos) findAccount(match func(*models.Account) bool) (*models.Account, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var oldest *models.Account
	for _, a := range r.accounts {
		if match(a) && (oldest == nil || a.CreatedAt.Before(oldest.CreatedAt)) {
			oldest = a
		}
	}
	if oldest == nil {
		return nil, notFound("account")
	}
	c := *oldest
	return &c, nil
}

func (r *Repos) FindAccountByProviderID(_ context.Context, providerID models.Providers, accountID string) (*models.Account, error) {
	return r.findAccount(func(a *models.Account) bool { return a.ProviderID == providerID && a.AccountID == accountID })
}

func (r *Repos) FindAccountByUserAndProvider(_ context.Context, userID string, providerID models.Providers) (*models.Account, error) {
	return r.findAccount(func(a *models.Account) bool { return a.UserID == userID && a.ProviderID == providerID })
}

func (r *Repos) UpdateAccount(_ context.Context, id string, data map[string]interface{}) (*models.Account, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	a, ok := r.accounts[id]
	if !ok {
		return nil, notFound("account")
	}
	next := *a
	if err := applyUpdates(&next, data); err != nil {
		return nil, err
	}
	next.UpdatedAt = time.Now().UTC()
	r.accounts[id] = &next
	c := next
	return &c, nil
}

func (r *Repos) DeleteAccounts(_ context.Context, userID string) error {
	return r.deleteAccountsWhere(func(a *models.Account) bool { return userID != "" && a.UserID == userID })
}

func (r *Repos) DeleteAccountByUserAndProvider(_ context.Context, userID, providerID string) error {
	return r.deleteAccountsWhere(func(a *models.Account) bool {
		return userID != "" && a.UserID == userID && string(a.ProviderID) == providerID
	})
}

func (r *Repos) DeleteAccount(_ context.Context, id string) error {
	return r.deleteAccountsWhere(func(a *models.Account) bool { return id != "" && a.ID == id })
}

func (r *Repos) deleteAccountsWhere(match func(*models.Account) bool) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, a := range r.accounts {
		if match(a) {
			delete(r.accounts, id)
		}
	}
	return nil
}

func (r *Repos) FindAccounts(_ context.Context, userID string) ([]models.Account, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := []models.Account{}
	for _, a := range r.accounts {
		if userID != "" && a.UserID == userID {
			out = append(out, *a)
		}
	}
	return out, nil
}

// ─── Verifications ───────────────────────────────────────────────────────────

func (r *Repos) UpsertVerificationValue(_ context.Context, v *models.Verification) (*models.Verification, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, existing := range r.verifications {
		if existing.Identifier == v.Identifier {
			delete(r.verifications, id)
		}
	}
	stamp(&v.Base)
	c := *v
	r.verifications[c.ID] = &c
	return v, nil
}

func (r *Repos) FindVerificationValue(_ context.Context, identifier string) (*models.Verification, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var newest *models.Verification
	for _, v := range r.verifications {
		if identifier != "" && v.Identifier == identifier && (newest == nil || v.CreatedAt.After(newest.CreatedAt)) {
			newest = v
		}
	}
	if newest == nil {
		return nil, notFound("verification")
	}
	c := *newest
	return &c, nil
}

func (r *Repos) DeleteVerificationByIdentifier(_ context.Context, identifier string) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, v := range r.verifications {
		if identifier != "" && v.Identifier == identifier {
			delete(r.verifications, id)
		}
	}
	return nil
}

func (r *Repos) ConsumeVerificationValue(_ context.Context, identifier string) (*models.Verification, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	var newest *models.Verification
	for _, v := range r.verifications {
		if identifier != "" && v.Identifier == identifier && (newest == nil || v.CreatedAt.After(newest.CreatedAt)) {
			newest = v
		}
	}
	if newest == nil {
		return nil, notFound("verification")
	}
	delete(r.verifications, newest.ID)
	if newest.IsExpired() {
		return nil, notFound("verification")
	}
	c := *newest
	return &c, nil
}

func (r *Repos) DeleteVerificationsByValue(_ context.Context, identifierPrefix, value string) error {
	if identifierPrefix == "" || value == "" {
		return nil
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	for id, v := range r.verifications {
		if v.Value == value && strings.HasPrefix(v.Identifier, identifierPrefix) {
			delete(r.verifications, id)
		}
	}
	return nil
}

func (r *Repos) DeleteExpiredVerifications(_ context.Context) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	for id, v := range r.verifications {
		if v.ExpiresAt.Before(now) {
			delete(r.verifications, id)
		}
	}
	return nil
}

func (r *Repos) UpdateVerificationValue(_ context.Context, id, oldValue, newValue string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// compare-and-swap under the write lock
	v, ok := r.verifications[id]
	if !ok || v.Value != oldValue {
		return false, nil
	}
	v.Value = newValue
	v.UpdatedAt = time.Now().UTC()
	return true, nil
}

func (r *Repos) CreateVerificationIfAbsent(_ context.Context, v *models.Verification) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// insert-if-absent by ID under the write lock (like the primary key of the SQL repository)
	if _, ok := r.verifications[v.ID]; ok {
		return false, nil
	}
	stamp(&v.Base)
	c := *v
	r.verifications[c.ID] = &c
	return true, nil
}

func (r *Repos) DeleteVerificationIfValue(_ context.Context, id, value string) (bool, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	// compare-and-delete under the write lock
	v, ok := r.verifications[id]
	if !ok || v.Value != value {
		return false, nil
	}
	delete(r.verifications, id)
	return true, nil
}

// ─── Helpers ─────────────────────────────────────────────────────────────────

// applyUpdates sets the Go fields named by data's keys, converting values the way GORM does
// (e.g. a string into a *string field, nil to the zero value).
func applyUpdates(dst any, data map[string]interface{}) error {
	rv := reflect.ValueOf(dst).Elem()
	for name, val := range data {
		f := rv.FieldByName(name)
		if !f.IsValid() || !f.CanSet() {
			return fmt.Errorf("memory: unknown field %q on %s", name, rv.Type().Name())
		}
		if val == nil {
			f.Set(reflect.Zero(f.Type()))
			continue
		}
		v := reflect.ValueOf(val)
		switch {
		case v.Type().AssignableTo(f.Type()):
			f.Set(v)
		case v.Type().ConvertibleTo(f.Type()):
			f.Set(v.Convert(f.Type()))
		case f.Kind() == reflect.Pointer && v.Type().ConvertibleTo(f.Type().Elem()):
			p := reflect.New(f.Type().Elem())
			p.Elem().Set(v.Convert(f.Type().Elem()))
			f.Set(p)
		case v.Kind() == reflect.Pointer && !v.IsNil() && v.Elem().Type().ConvertibleTo(f.Type()):
			f.Set(v.Elem().Convert(f.Type()))
		default:
			return fmt.Errorf("memory: cannot assign %T to %s.%s", val, rv.Type().Name(), name)
		}
	}
	return nil
}

func fieldValue(u *models.User, name string) any {
	f := reflect.ValueOf(u).Elem().FieldByName(name)
	if f.Kind() == reflect.Pointer {
		if f.IsNil() {
			return nil
		}
		f = f.Elem()
	}
	return f.Interface()
}

func lessValue(a, b any) bool {
	switch x := a.(type) {
	case time.Time:
		y, _ := b.(time.Time)
		return x.Before(y)
	case bool:
		y, _ := b.(bool)
		return !x && y
	case nil:
		return b != nil
	}
	return fmt.Sprint(a) < fmt.Sprint(b)
}

func containsFold(s, sub string) bool {
	return strings.Contains(strings.ToLower(s), strings.ToLower(sub))
}

func page[T any](items []T, pageNum, limit int) []T {
	offset := 0
	if pageNum > 1 {
		offset = (pageNum - 1) * limit
	}
	if offset >= len(items) {
		return []T{}
	}
	end := offset + limit
	if end > len(items) {
		end = len(items)
	}
	return items[offset:end]
}
