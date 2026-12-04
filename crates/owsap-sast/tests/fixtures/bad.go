// SAST-lite fixture: risky patterns, on purpose.

package demo

import (
	"database/sql"
	"fmt"
	"unsafe"
)

func query(db *sql.DB, id string) {
	q := fmt.Sprintf("SELECT * FROM users WHERE id = '%s'", id)
	_, _ = db.Exec(q)
	_ = unsafe.Pointer(&id)
}
