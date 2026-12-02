package semgrepfixtures

import (
	"context"
	"database/sql"
	"fmt"
)

func queryBad(db *sql.DB, user string) {
	// ruleid: ark-sql-sprintf
	_, _ = db.Query(fmt.Sprintf("SELECT secret FROM users WHERE name = '%s'", user))
}

func queryGood(ctx context.Context, db *sql.DB, user string) {
	// ok: ark-sql-sprintf
	_ = db.QueryRowContext(ctx, "SELECT secret FROM users WHERE name = ?", user)
}
