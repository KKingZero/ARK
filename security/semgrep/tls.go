package semgrepfixtures

import "crypto/tls"

func badTLS() *tls.Config {
	// ruleid: ark-insecure-skip-verify-literal
	return &tls.Config{InsecureSkipVerify: true}
}

func goodTLS(skip bool) *tls.Config {
	// ok: ark-insecure-skip-verify-literal
	return &tls.Config{InsecureSkipVerify: skip}
}
