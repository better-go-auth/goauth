package services

import (
	"context"

	"github.com/better-go-auth/goauth/src/models"
	"github.com/better-go-auth/goauth/src/models/dtos"
)

// Test-only access to the first-use race paths.

// CountFailedAttempt counts one wrong code against the pending sign-in identifier of userID.
func (s *Service) CountFailedAttempt(ctx context.Context, userID, identifier string) {
	s.countFailedAttempt(ctx, &pending{user: dtos.UserResponse{ID: userID}, identifier: identifier})
}

// AcceptTOTPStep records step as accepted for userID (false = replay).
func (s *Service) AcceptTOTPStep(ctx context.Context, userID string, step uint64) (bool, error) {
	return s.acceptTOTPStep(ctx, userID, step)
}

// AttemptsRow returns the counter row of the challenge (nil when missing).
func (s *Service) AttemptsRow(ctx context.Context, identifier string) (*models.Verification, error) {
	return s.findVerification(ctx, challengeAttemptsIdentifier(identifier))
}

// ChallengeRow returns the pending sign-in row (nil when revoked).
func (s *Service) ChallengeRow(ctx context.Context, identifier string) (*models.Verification, error) {
	return s.findVerification(ctx, identifier)
}
