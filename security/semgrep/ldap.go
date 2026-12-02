package semgrepfixtures

import (
	"fmt"

	"github.com/go-ldap/ldap/v3"
)

func filterBad(sam string) string {
	// ruleid: ark-ldap-filter-unescaped
	return fmt.Sprintf("(sAMAccountName=%s)", sam)
}

func filterGood(sam string) string {
	// ok: ark-ldap-filter-unescaped
	return fmt.Sprintf("(sAMAccountName=%s)", ldap.EscapeFilter(sam))
}

func domainAdminsBad(baseDN string) string {
	// ruleid: ark-ldap-filter-unescaped
	return "(&(objectCategory=person)(objectClass=user)(memberOf=CN=Domain Admins,CN=Users," + baseDN + "))"
}

func domainAdminsGood(baseDN string) string {
	// ok: ark-ldap-filter-unescaped
	return "(&(objectCategory=person)(objectClass=user)(memberOf=CN=Domain Admins,CN=Users," + ldap.EscapeFilter(baseDN) + "))"
}
