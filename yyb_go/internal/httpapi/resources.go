package httpapi

import (
	"os"
	"path/filepath"
)

// resources describes the runtime data directory. HTML templates are embedded
// in the binary (yyb_go/resource) and intentionally not part of this layout.
type resources struct {
	Root    string
	DB      string
	Avatars string
	QR      string
}

func ensureResources(root string) (resources, error) {
	res := resources{
		Root:    root,
		DB:      filepath.Join(root, "db"),
		Avatars: filepath.Join(root, "avatars"),
		QR:      filepath.Join(root, "qr"),
	}
	// Runtime data holds credentials and session images: keep directories
	// private to the service user.
	for _, p := range []string{res.DB, res.Avatars, res.QR} {
		if err := os.MkdirAll(p, 0o700); err != nil {
			return res, err
		}
	}
	return res, nil
}

func (r resources) avatarPath(openid string) string {
	return filepath.Join(r.Avatars, safeName(openid)+".jpg")
}

func (r resources) qrPath(sessionID string) string {
	return filepath.Join(r.QR, sessionID+".jpg")
}
