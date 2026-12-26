// Package dash is the part of the dashboard that all Canopy products share:
// pages, navigation, permissions and the audit log. Each product is a Module.
package dash

import (
	"context"
	"fmt"
	"io/fs"
	"net/http"
	"strings"

	"github.com/Canopy-EdTech/Dashboard/internal/auth"
)

// Module is one Canopy product, or a built-in section of the dashboard.
type Module interface {
	// ID is a short lower-case name. The module's pages live under /ID/, its
	// permissions are called ID.name, and it signs its audit entries with it.
	ID() string
	Name() string
	Description() string
	// Permissions lists what administrators can be allowed to do.
	Permissions() []Permission
	// Nav lists the module's main pages. The first one a person may open is
	// where the module's own link leads.
	Nav() []NavItem
	// Templates holds the module's pages as *.html files.
	Templates() fs.FS
	// Check returns an error if the product's tables are missing or outdated.
	Check(ctx context.Context) error
	Routes(r *Router)
}

// Permission is something an administrator can be allowed to do.
type Permission struct {
	ID    string // without the module's prefix
	Label string
	Hint  string
}

// NavItem is a link in a module's navigation.
type NavItem struct {
	Path       string // relative to the module, such as "/rules"
	Label      string
	Permission string // as in Router.Handle
}

// Any is the permission for pages open to everyone with some access to the
// module.
const Any = "*"

// Handler serves a page. A returned error becomes an error page.
type Handler func(c *Ctx) error

// Router registers a module's pages.
type Router struct {
	server *Server
	module Module
}

// Handle registers a page, such as "GET /rules/{id}", for administrators with
// a permission. There is deliberately no way to leave the permission out.
func (r *Router) Handle(pattern, permission string, h Handler) {
	method, path, ok := strings.Cut(pattern, " ")
	if !ok || !strings.HasPrefix(path, "/") {
		panic(fmt.Sprintf("module %s: bad pattern %q", r.module.ID(), pattern))
	}
	mustDeclare(r.module, permission)
	if path == "/" {
		path = "/{$}"
	}
	full := r.module.ID() + "." + permission
	r.server.mux.Handle(method+" /"+r.module.ID()+path, r.server.page(r.module, func(c *Ctx) error {
		if !c.Admin.Can(full) {
			return ErrForbidden
		}
		return h(c)
	}))
}

func mustDeclare(m Module, permission string) {
	if permission == Any {
		return
	}
	for _, p := range m.Permissions() {
		if p.ID == permission {
			return
		}
	}
	panic(fmt.Sprintf("module %s: permission %q is not declared", m.ID(), permission))
}

// home returns the first page of m that admin may open, or "".
func home(m Module, admin *auth.Admin) string {
	for _, item := range m.Nav() {
		if admin.Can(m.ID() + "." + item.Permission) {
			return "/" + m.ID() + item.Path
		}
	}
	return ""
}

var _ http.Handler = (*Server)(nil)
