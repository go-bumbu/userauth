package cookieauth

import (
	"fmt"

	"github.com/gorilla/securecookie"
	"github.com/gorilla/sessions"
)

// NewFsStore is a convenience function to generate a new session store that stores data on filesystem.
// It uses a secure cookie to keep the session id.
//
// It overrides gorilla's cookie defaults with this package's policy
// (cookieattrs.go), which gorilla leaves without HttpOnly, Secure or SameSite.
func NewFsStore(path string, HashKey, BlockKey []byte) (*sessions.FilesystemStore, error) {
	hashL := len(HashKey)
	if hashL != 32 && hashL != 64 {
		return nil, fmt.Errorf("HashKey length should be 32 or 64 bytes")
	}
	blockKeyL := len(BlockKey)
	if blockKeyL != 16 && blockKeyL != 24 && blockKeyL != 32 {
		return nil, fmt.Errorf("blockKey length should be 16, 24 or 32 bytes")
	}
	fsStore := sessions.NewFilesystemStore(path, HashKey, BlockKey)
	fsStore.Options = storeOptions()
	fsStore.MaxAge(fsStore.Options.MaxAge)
	return fsStore, nil
}

// NewCookieStore creates a new cookie store with the given keys. Its cookies
// carry this package's attribute policy (cookieattrs.go); adjust the returned
// store's Options to deviate from it.
func NewCookieStore(HashKey, BlockKey []byte) (*sessions.CookieStore, error) {
	hashL := len(HashKey)
	if hashL != 32 && hashL != 64 {
		return nil, fmt.Errorf("HashKey length should be 32 or 64 bytes")
	}
	blockKeyL := len(BlockKey)
	if blockKeyL != 16 && blockKeyL != 24 && blockKeyL != 32 {
		return nil, fmt.Errorf("blockKey length should be 16, 24 or 32 bytes")
	}

	cs := &sessions.CookieStore{
		Codecs:  securecookie.CodecsFromPairs(HashKey, BlockKey),
		Options: storeOptions(),
	}
	cs.MaxAge(cs.Options.MaxAge)
	return cs, nil
}
