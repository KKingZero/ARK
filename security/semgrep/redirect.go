package semgrepfixtures

import "net/http"

func bounce(w http.ResponseWriter, r *http.Request, next string) {
	// ruleid: ark-open-redirect
	http.Redirect(w, r, next, http.StatusFound)
}

func stay(w http.ResponseWriter, r *http.Request) {
	// ok: ark-open-redirect
	http.Redirect(w, r, "/home", http.StatusFound)
}
