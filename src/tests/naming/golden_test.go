package naming_test

// defaultSchemaGolden is the complete schema (tables, columns, indexes, foreign keys) that goauth produced
// on SQLite before naming became configurable, for core + org + jwt + two-factor + passkey. The default
// naming preset must keep producing exactly this so existing databases keep working.
const defaultSchemaGolden = `T account
  C access_token text nn=0
  C access_token_expires_at datetime nn=0
  C account_id text nn=1
  C created_at datetime nn=1
  C id text nn=0
  C id_token text nn=0
  C password text nn=0
  C provider_id text nn=1
  C refresh_token text nn=0
  C refresh_token_expires_at datetime nn=0
  C scope text nn=0
  C updated_at datetime nn=1
  C user_id text nn=1
  I idx_account_user_id u=0 (user_id)
  I idx_provider_account u=1 (account_id,provider_id)
  I sqlite_autoindex_account_1 u=1 (id)
  F account.user_id->user.id
T invitation
  C accepted_at datetime nn=0
  C accepted_by_id text nn=0
  C created_at datetime nn=1
  C email text nn=1
  C expires_at datetime nn=1
  C id text nn=0
  C inviter_id text nn=1
  C organization_id text nn=1
  C role text nn=1
  C status text nn=1
  C team_id text nn=0
  C updated_at datetime nn=1
  I idx_invitation_email u=0 (email)
  I idx_invitation_inviter_id u=0 (inviter_id)
  I idx_invitation_organization_id u=0 (organization_id)
  I sqlite_autoindex_invitation_1 u=1 (id)
  F invitation.inviter_id->user.id
  F invitation.organization_id->organization.id
T jwks
  C alg text nn=0
  C created_at datetime nn=1
  C crv text nn=0
  C expires_at datetime nn=0
  C id text nn=0
  C private_key text nn=1
  C public_key text nn=1
  I sqlite_autoindex_jwks_1 u=1 (id)
T member
  C created_at datetime nn=1
  C id text nn=0
  C organization_id text nn=1
  C role text nn=1
  C updated_at datetime nn=1
  C user_id text nn=1
  I idx_member_org_user u=1 (organization_id,user_id)
  I idx_member_organization_id u=0 (organization_id)
  I idx_member_user_id u=0 (user_id)
  I sqlite_autoindex_member_1 u=1 (id)
  F member.organization_id->organization.id
  F member.user_id->user.id
T organization
  C created_at datetime nn=1
  C created_by text nn=0
  C id text nn=0
  C logo text nn=0
  C metadata text nn=0
  C name text nn=1
  C org_type text nn=0
  C slug text nn=1
  C status text nn=1
  C updated_at datetime nn=1
  I idx_organization_created_by u=0 (created_by)
  I idx_organization_slug u=1 (slug)
  I sqlite_autoindex_organization_1 u=1 (id)
T organizationRole
  C created_at datetime nn=1
  C id text nn=0
  C ops text nn=0
  C organization_id text nn=1
  C permission text nn=1
  C role text nn=1
  C updated_at datetime nn=1
  I idx_org_role u=1 (organization_id,role)
  I sqlite_autoindex_organizationRole_1 u=1 (id)
  F organizationRole.organization_id->organization.id
T passkey
  C aaguid text nn=0
  C backed_up numeric nn=1
  C counter integer nn=1
  C created_at datetime nn=0
  C credential_id text nn=1
  C device_type text nn=1
  C id text nn=0
  C name text nn=0
  C public_key text nn=1
  C transports text nn=0
  C user_id text nn=1
  I idx_passkey_credential_id u=0 (credential_id)
  I idx_passkey_credential_id_unique u=1 (credential_id)
  I idx_passkey_user_id u=0 (user_id)
  I sqlite_autoindex_passkey_1 u=1 (id)
T session
  C active_organization_id text nn=0
  C active_organization_role text nn=0
  C active_organization_type text nn=0
  C active_team_id text nn=0
  C created_at datetime nn=1
  C device_id text nn=0
  C device_name text nn=0
  C device_token text nn=0
  C device_type text nn=0
  C expires_at datetime nn=1
  C id text nn=0
  C impersonated_by text nn=0
  C ip_address text nn=0
  C last_used_at datetime nn=0
  C token text nn=1
  C updated_at datetime nn=1
  C user_agent text nn=0
  C user_id text nn=1
  I idx_session_token u=1 (token)
  I idx_session_user_id u=0 (user_id)
  I sqlite_autoindex_session_1 u=1 (id)
  F session.impersonated_by->user.id
  F session.user_id->user.id
T team
  C created_at datetime nn=1
  C id text nn=0
  C name text nn=1
  C organization_id text nn=1
  C updated_at datetime nn=1
  I idx_team_organization_id u=0 (organization_id)
  I sqlite_autoindex_team_1 u=1 (id)
  F team.organization_id->organization.id
T teamMember
  C created_at datetime nn=1
  C id text nn=0
  C team_id text nn=1
  C updated_at datetime nn=1
  C user_id text nn=1
  I idx_teamMember_team_id u=0 (team_id)
  I idx_teamMember_user_id u=0 (user_id)
  I sqlite_autoindex_teamMember_1 u=1 (id)
  F teamMember.team_id->team.id
  F teamMember.user_id->user.id
T twoFactor
  C backup_codes text nn=1
  C id text nn=0
  C secret text nn=1
  C user_id text nn=1
  C verified numeric nn=1
  I idx_twoFactor_user_id u=0 (user_id)
  I sqlite_autoindex_twoFactor_1 u=1 (id)
T user
  C ban_expires datetime nn=0
  C ban_reason text nn=0
  C banned numeric nn=0
  C bio text nn=0
  C created_at datetime nn=1
  C date_of_birth datetime nn=0
  C deleted_at datetime nn=0
  C display_name text nn=0
  C display_username text nn=0
  C email text nn=1
  C email_verified numeric nn=1
  C first_name text nn=0
  C gender text nn=0
  C id text nn=0
  C image text nn=0
  C is_anonymous numeric nn=1
  C last_login_at datetime nn=0
  C last_login_ip text nn=0
  C last_name text nn=0
  C last_seen datetime nn=0
  C locale text nn=0
  C name text nn=1
  C phone_number text nn=0
  C phone_number_verified numeric nn=1
  C role text nn=0
  C timezone text nn=0
  C two_factor_enabled numeric nn=1
  C updated_at datetime nn=1
  C username text nn=0
  I idx_user_deleted_at u=0 (deleted_at)
  I idx_user_email u=1 (email)
  I idx_user_phone_number u=1 (phone_number)
  I idx_user_username u=1 (username)
  I sqlite_autoindex_user_1 u=1 (id)
T verification
  C callback_url text nn=0
  C created_at datetime nn=1
  C expires_at datetime nn=1
  C id text nn=0
  C identifier text nn=1
  C updated_at datetime nn=1
  C user_id text nn=0
  C value text nn=1
  I idx_verification_identifier u=0 (identifier)
  I sqlite_autoindex_verification_1 u=1 (id)
`
