package node

import (
	"bytes"
	"errors"
	"io"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"github.com/w3743/salp/pkg/sealer"
)

func nodeSealer(cfg Config) (sealer.Sealer, error) {
	setting := sealer.SealerConfig{Dir: filepath.Join(cfg.DataDir, "sealer"), RequireHardware: cfg.SealerRequireHardware}
	if cfg.SealerRequireHardware && runtime.GOOS == "darwin" {
		return nil, sealer.ErrHardwareKeyRequired
	}
	if cfg.SealerPassphraseFile != "" {
		if cfg.SealerRequireHardware || runtime.GOOS == "windows" {
			return nil, errors.New("passphrase sealing cannot be combined with the selected hardware or Windows backend")
		}
		f, err := os.Open(cfg.SealerPassphraseFile)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil {
			return nil, err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return nil, errors.New("sealer passphrase must be a private regular file (mode 0600)")
		}
		raw, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil {
			return nil, err
		}
		defer clear(raw)
		password := bytes.TrimSuffix(bytes.TrimSuffix(raw, []byte("\n")), []byte("\r"))
		if len(password) < 16 || len(raw) > 4096 {
			return nil, errors.New("sealer passphrase must be at least 16 bytes and at most 4096 bytes")
		}
		setting.Backend = "argon2id"
		setting.Passphrase = password
	}
	protection, err := sealer.NewPlatformSealer(setting)
	if err == nil && protection.BackendName() == "argon2id" && len(setting.Passphrase) == 0 {
		log.Print("salp: 本机使用软件密封，密钥和数据同目录；敏感部署应配置硬件或独立口令文件")
	}
	return protection, err
}
