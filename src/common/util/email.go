package util

import "net/mail"

// ValidEmail accepts only a bare address ("a@b.co"), rejecting display-name forms like "Bob <a@b.co>"
// (the rule core sign-up, the access-token plugin and the email-OTP plugin share).
func ValidEmail(email string) bool {
	a, err := mail.ParseAddress(email)
	return err == nil && a.Address == email
}
