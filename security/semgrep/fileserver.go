package semgrepfixtures

import "net/http"

func publish(dir string) http.Handler {
	// ruleid: ark-unauthenticated-fileserver
	return http.FileServer(http.Dir(dir))
}
