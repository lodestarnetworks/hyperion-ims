// Package luarun runs a Lua script with the system's Lua library, loaded
// at run time (no Lua is built into Hyperion). It exists so that the
// call scripts written for FreeSWITCH's mod_lua run under Hyperion on a
// host that has the library FreeSWITCH used but no "lua" program.
package luarun

/*
#cgo LDFLAGS: -ldl
#include <dlfcn.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>

typedef struct lua_State lua_State;
static void *hx_lib;
static lua_State *(*hx_newstate)(void);
static void (*hx_openlibs)(lua_State *);
static int (*hx_loadstring)(lua_State *, const char *);
// Lua 5.2 to 5.4: lua_pcallk(L, nargs, nresults, msgh, ctx, k). ctx is an
// int in 5.2 and an intptr_t later: a zero in a register either way.
static int (*hx_pcallk)(lua_State *, int, int, int, long, void *);
// Lua 5.1 and LuaJIT.
static int (*hx_pcall)(lua_State *, int, int, int);
static const char *(*hx_tolstring)(lua_State *, int, size_t *);
static void (*hx_close)(lua_State *);

static const char *hx_lua_open(const char *name) {
	hx_lib = dlopen(name, RTLD_NOW | RTLD_GLOBAL);
	if (!hx_lib) return dlerror();
	hx_newstate = dlsym(hx_lib, "luaL_newstate");
	hx_openlibs = dlsym(hx_lib, "luaL_openlibs");
	hx_loadstring = dlsym(hx_lib, "luaL_loadstring");
	hx_pcallk = dlsym(hx_lib, "lua_pcallk");
	hx_pcall = dlsym(hx_lib, "lua_pcall");
	hx_tolstring = dlsym(hx_lib, "lua_tolstring");
	hx_close = dlsym(hx_lib, "lua_close");
	if (!hx_newstate || !hx_openlibs || !hx_loadstring || (!hx_pcallk && !hx_pcall) || !hx_tolstring || !hx_close)
		return "not a Lua library";
	return NULL;
}

static int hx_lua_run(const char *chunk, char **err) {
	lua_State *L = hx_newstate();
	if (!L) { *err = strdup("out of memory"); return 1; }
	hx_openlibs(L);
	int rc = hx_loadstring(L, chunk);
	if (rc == 0) rc = hx_pcallk ? hx_pcallk(L, 0, 0, 0, 0, NULL) : hx_pcall(L, 0, 0, 0);
	if (rc != 0) {
		const char *m = hx_tolstring(L, -1, NULL);
		*err = strdup(m ? m : "error");
	}
	hx_close(L);
	return rc;
}
*/
import "C"

import (
	_ "embed"
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
	"unsafe"
)

// Libraries are tried in this order: the 5.2 that FreeSWITCH's mod_lua
// links first, so its scripts meet the same language.
var Libraries = []string{"liblua5.2.so.0", "liblua5.3.so.0", "liblua5.4.so.0", "liblua5.1.so.0", "libluajit-5.1.so.2",
	"liblua.so.5.4", "liblua.so.5.3", "liblua.so.5.2", "liblua.so"}

//go:embed session.lua
var sessionLua string

// ErrNoLua is returned when no Lua library can be loaded.
var ErrNoLua = errors.New("no Lua library found (install liblua5.2-0, or set HYPERION_LUA to the library's path)")

// Open loads a Lua library and returns its name.
func Open() (string, error) {
	names := Libraries
	if v := os.Getenv("HYPERION_LUA"); v != "" {
		names = []string{v}
	}
	var last string
	for _, n := range names {
		cn := C.CString(n)
		msg := C.hx_lua_open(cn)
		C.free(unsafe.Pointer(cn))
		if msg == nil {
			return n, nil
		}
		last = C.GoString(msg)
	}
	if len(names) == 1 {
		return "", fmt.Errorf("%s: %s", names[0], last)
	}
	return "", ErrNoLua
}

// Available reports whether a Lua library can be loaded.
func Available() bool {
	_, err := Open()
	return err == nil
}

func quote(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '"' || c == '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case c < 32 || c > 126:
			b.WriteString(`\` + strconv.Itoa(int(c)/100) + strconv.Itoa(int(c)/10%10) + strconv.Itoa(int(c)%10))
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// RunSession runs a call script written for FreeSWITCH's mod_lua: the
// script sees mod_lua's "session", "freeswitch" and "argv", which talk to
// the application server over standard input and output (Hyperion's call
// script protocol). It returns when the script has ended.
func RunSession(script string, args []string) error {
	if _, err := Open(); err != nil {
		return err
	}
	list := make([]string, 0, len(args)+1)
	list = append(list, quote(script))
	for _, a := range args {
		list = append(list, quote(a))
	}
	return run("HYPERION_ARGS = {" + strings.Join(list, ", ") + "}\n" + sessionLua)
}

// Run runs a plain Lua chunk (tests).
func Run(chunk string) error {
	if _, err := Open(); err != nil {
		return err
	}
	return run(chunk)
}

func run(chunk string) error {
	cs := C.CString(chunk)
	defer C.free(unsafe.Pointer(cs))
	var cerr *C.char
	if rc := C.hx_lua_run(cs, &cerr); rc != 0 {
		msg := "lua error"
		if cerr != nil {
			msg = C.GoString(cerr)
			C.free(unsafe.Pointer(cerr))
		}
		return errors.New(msg)
	}
	return nil
}
