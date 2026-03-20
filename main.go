package main

import (
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"unicode"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
)

const (
	// capabilitiesCommand is the single argument that makes the helper print its
	// optional features and exit, so that a launcher can test for one before it
	// relies on it.
	capabilitiesCommand = "capabilities"

	// passwordEnvCapability names the password-env argument in the capability
	// list.
	passwordEnvCapability = "password-env"

	// redactedArg replaces a secret value in a logged argument list.
	redactedArg = "<redacted>"
)

// secretArgTokens are the name tokens that mark an argument as one whose value
// is a secret. A name is split on '-' and '_' and compared token by token, so
// "password-env" and "lac_password" match and "passive" does not.
var secretArgTokens = map[string]struct{}{
	"password": {},
	"passwd":   {},
	"pass":     {},
	"secret":   {},
	"key":      {},
	"token":    {},
	"psk":      {},
}

type parsedArgs struct {
	Listen   string
	CertDir  string
	Endpoint string
	MTU      int
	MSSClamp *int // nil=auto, 0=off, >0=forced
	User     string
	Password string
	// PasswordGiven records that the password argument was present, which an
	// empty Password cannot say.
	PasswordGiven bool
	// PasswordEnv names the environment variable that carries the password. The
	// argument list of a process is readable by every local user; its
	// environment is not.
	PasswordEnv string
	// PasswordEnvGiven records that the password-env argument was present, which
	// an empty PasswordEnv cannot say.
	PasswordEnvGiven bool
	// MissingValue is "password" or "password-env" when that word is the last
	// argument and so has no value, and is empty otherwise.
	MissingValue  string
	ServerRouteIP string
	Ignored       []string
}

// writeCapabilities prints one capability name on each line.
func writeCapabilities(w io.Writer) error {
	_, err := fmt.Fprintln(w, passwordEnvCapability)
	return err
}

// resolvePassword takes the password from the variable that password-env names
// and removes that variable from the environment of this process, so that no
// child inherits it. Giving both password and password-env is an error, and so
// is naming a variable that is not set: neither case has an answer that can be
// chosen for the operator. A password-env argument with an empty name is an
// error for the same reason: without it the login would go on with an empty
// password that nobody chose.
func resolvePassword(cfg *parsedArgs) error {
	if cfg.PasswordEnv == "" {
		if cfg.PasswordEnvGiven {
			return errors.New("password-env names no variable")
		}
		return nil
	}
	if cfg.PasswordGiven {
		return errors.New("password and password-env are both set")
	}
	value, ok := os.LookupEnv(cfg.PasswordEnv)
	if !ok {
		return fmt.Errorf("password-env names the variable %q, which is not set", cfg.PasswordEnv)
	}
	if err := os.Unsetenv(cfg.PasswordEnv); err != nil {
		return fmt.Errorf("remove %q from the environment: %w", cfg.PasswordEnv, err)
	}
	cfg.Password = value
	return nil
}

// isSecretArgName reports whether word names an argument whose value is a
// secret. Leading '-' and '+' and everything from the first '=' are not part of
// the name.
func isSecretArgName(word string) bool {
	name := strings.ToLower(strings.TrimLeft(word, "-+"))
	if i := strings.IndexByte(name, '='); i >= 0 {
		name = name[:i]
	}
	for _, token := range strings.FieldsFunc(name, func(r rune) bool { return r == '-' || r == '_' }) {
		if _, ok := secretArgTokens[token]; ok {
			return true
		}
	}
	return false
}

// holdsSecretArgName reports whether one of the parts of word, as white space
// divides it, names an argument whose value is a secret.
func holdsSecretArgName(word string) bool {
	return slices.ContainsFunc(strings.Fields(word), isSecretArgName)
}

// redactArgs returns a copy of args for logging, with the value of each secret
// argument replaced. The value is the text after '=' in the same word, or the
// next word when there is no '='. Every original word is examined as a name,
// including one that was hidden as a value, and a word that is already hidden
// stays hidden whole.
//
// A word with white space in it is a command line of its own. When one of its
// parts is the name of a secret, the whole word is replaced: where the value
// ends in such a word is not known, so no part of it is printed. The word is
// then examined as a name like every other word.
func redactArgs(args []string) []string {
	out := make([]string, len(args))
	copy(out, args)
	hidden := make([]bool, len(args))
	for i, word := range args {
		if !hidden[i] && strings.ContainsFunc(word, unicode.IsSpace) && holdsSecretArgName(word) {
			out[i] = redactedArg
			hidden[i] = true
		}
		if !isSecretArgName(word) {
			continue
		}
		if j := strings.IndexByte(word, '='); j > 0 {
			if !hidden[i] {
				out[i] = word[:j+1] + redactedArg
			}
			continue
		}
		if i+1 < len(args) {
			out[i+1] = redactedArg
			hidden[i+1] = true
		}
	}
	return out
}

func parseArgs(args []string) parsedArgs {
	cfg := parsedArgs{
		Listen: "127.0.0.1:8443",
	}

	logLevel := ""
	for i := 0; i < len(args); i++ {
		key := args[i]
		if key == "-l" && i+1 < len(args) {
			logLevel = args[i+1]
			_ = logLevel
			i++
			continue
		}
		if i+1 < len(args) {
			val := args[i+1]
			switch key {
			case "listen":
				cfg.Listen = val
				i++
				continue
			case "cert-dir":
				cfg.CertDir = val
				i++
				continue
			case "endpoint":
				cfg.Endpoint = val
				i++
				continue
			case "mtu":
				n := 0
				for _, c := range val {
					if c >= '0' && c <= '9' {
						n = n*10 + int(c-'0')
					}
				}
				cfg.MTU = n
				i++
				continue
			case "user":
				cfg.User = val
				i++
				continue
			case "password":
				cfg.Password = val
				cfg.PasswordGiven = true
				i++
				continue
			case "password-env":
				cfg.PasswordEnv = val
				cfg.PasswordEnvGiven = true
				i++
				continue
			case "server-route":
				cfg.ServerRouteIP = val
				i++
				continue
			case "mss-clamp":
				n := 0
				for _, c := range val {
					if c >= '0' && c <= '9' {
						n = n*10 + int(c-'0')
					}
				}
				cfg.MSSClamp = &n
				i++
				continue
			}
		} else if key == "password" || key == "password-env" {
			cfg.MissingValue = key
			continue
		}
		cfg.Ignored = append(cfg.Ignored, key)
	}
	return cfg
}

// answerQuery handles an argument list that asks about the helper and starts no
// session. The only one is the single word "capabilities", for which the
// capability list goes to stdout. handled is false for every other argument
// list, and nothing is written for it.
func answerQuery(args []string, stdout io.Writer) (handled bool, err error) {
	if len(args) != 1 || args[0] != capabilitiesCommand {
		return false, nil
	}
	return true, writeCapabilities(stdout)
}

// loadConfig reads the arguments of a session and resolves the password.
//
// The words that are not known are reported at Warn through redactArgs, because
// an operator can put a password among them. A password or password-env
// argument without a value is an error and not an ignored word: the login would
// otherwise go on with an empty password that nobody chose.
func loadConfig(args []string, logger *zap.Logger) (parsedArgs, error) {
	cfg := parseArgs(args)
	if len(cfg.Ignored) > 0 {
		logger.Warn("ignored unknown args", zap.Strings("args", redactArgs(cfg.Ignored)))
	}
	if cfg.MissingValue != "" {
		return cfg, fmt.Errorf("the argument %s has no value", cfg.MissingValue)
	}
	if err := resolvePassword(&cfg); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func main() {
	if handled, err := answerQuery(os.Args[1:], os.Stdout); handled {
		if err != nil {
			os.Exit(1)
		}
		return
	}

	logLevel := "info"
	for i, a := range os.Args[1:] {
		if a == "-l" && i+1 < len(os.Args[1:]) {
			logLevel = os.Args[i+2]
			break
		}
	}

	zapLevel := zapcore.InfoLevel
	switch strings.ToLower(logLevel) {
	case "debug":
		zapLevel = zapcore.DebugLevel
	case "warn":
		zapLevel = zapcore.WarnLevel
	case "error":
		zapLevel = zapcore.ErrorLevel
	}

	zapCfg := zap.NewProductionConfig()
	zapCfg.Level.SetLevel(zapLevel)
	zapCfg.Encoding = "console"
	logger, err := zapCfg.Build()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to init logger: %v\n", err)
		os.Exit(1)
	}
	defer logger.Sync()

	l := logger.Named("sstp")

	cfg, err := loadConfig(os.Args[1:], l)
	if err != nil {
		l.Fatal("invalid password arguments", zap.Error(err))
	}

	if cfg.CertDir == "" {
		l.Fatal("cert-dir is required")
	}

	discLog := "none"
	if cfg.Endpoint != "" {
		discLog = cfg.Endpoint
	}
	l.Info("starting",
		zap.String("listen", cfg.Listen),
		zap.String("certDir", cfg.CertDir),
		zap.String("discriminator", discLog))

	if cfg.Endpoint == "" {
		bridge := &SSTPBridge{
			ListenAddr:    cfg.Listen,
			CertDir:       cfg.CertDir,
			Logger:        l,
			MTU:           cfg.MTU,
			MSSClamp:      cfg.MSSClamp,
			PAPUser:       cfg.User,
			PAPPass:       cfg.Password,
			ServerRouteIP: cfg.ServerRouteIP,
		}
		if err := bridge.Run(); err != nil {
			l.Info("session ended", zap.Error(err))
		}
		return
	}

	master, ipcServer, err := TryBecomeMaster(cfg.Endpoint)
	if err != nil {
		l.Fatal("MLPPP IPC election failed", zap.Error(err))
	}

	if master {
		bridge := &SSTPBridge{
			ListenAddr:    cfg.Listen,
			CertDir:       cfg.CertDir,
			Logger:        l,
			Discriminator: cfg.Endpoint,
			PAPUser:       cfg.User,
			PAPPass:       cfg.Password,
			MTU:           cfg.MTU,
			MSSClamp:      cfg.MSSClamp,
			IPCServer:     ipcServer,
			ServerRouteIP: cfg.ServerRouteIP,
		}
		if err := bridge.Run(); err != nil {
			l.Info("session ended", zap.Error(err))
		}
	} else {
		worker := &MLPPPWorker{
			ListenAddr:    cfg.Listen,
			CertDir:       cfg.CertDir,
			Discriminator: cfg.Endpoint,
			PAPUser:       cfg.User,
			PAPPass:       cfg.Password,
			MTU:           cfg.MTU,
			Logger:        l,
			ServerRouteIP: cfg.ServerRouteIP,
		}
		if err := worker.Run(); err != nil {
			l.Info("MLPPP worker exited", zap.Error(err))
		}
	}
}
