package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"reflect"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestParseArgsReadsPasswordEnv(t *testing.T) {
	cfg := parseArgs([]string{"cert-dir", "/tmp/certs", "user", "alice", "password-env", "PPP_SSTP_PASSWORD"})
	if cfg.PasswordEnv != "PPP_SSTP_PASSWORD" {
		t.Fatalf("PasswordEnv = %q", cfg.PasswordEnv)
	}
	if cfg.PasswordGiven || cfg.Password != "" {
		t.Fatalf("password must not be set by password-env alone: given=%v value=%q", cfg.PasswordGiven, cfg.Password)
	}
	if len(cfg.Ignored) != 0 {
		t.Fatalf("Ignored = %v", cfg.Ignored)
	}
}

func TestParseArgsRecordsAnEmptyPassword(t *testing.T) {
	cfg := parseArgs([]string{"password", ""})
	if !cfg.PasswordGiven {
		t.Fatal("an empty password argument must still be recorded as given")
	}
}

func TestResolvePasswordReadsAndRemovesTheVariable(t *testing.T) {
	const name = "PPP_SSTP_TEST_PASSWORD"
	t.Setenv(name, "hunter2")
	cfg := parsedArgs{PasswordEnv: name}
	if err := resolvePassword(&cfg); err != nil {
		t.Fatalf("resolvePassword: %v", err)
	}
	if cfg.Password != "hunter2" {
		t.Fatalf("Password = %q", cfg.Password)
	}
	if _, ok := os.LookupEnv(name); ok {
		t.Fatal("the variable must be removed after the read")
	}
}

func TestResolvePasswordAcceptsAnEmptyValue(t *testing.T) {
	const name = "PPP_SSTP_TEST_PASSWORD"
	t.Setenv(name, "")
	cfg := parsedArgs{PasswordEnv: name}
	if err := resolvePassword(&cfg); err != nil {
		t.Fatalf("a variable that is set and empty is a password, not an error: %v", err)
	}
}

func TestResolvePasswordRejectsBothForms(t *testing.T) {
	const name = "PPP_SSTP_TEST_PASSWORD"
	t.Setenv(name, "hunter2")
	cfg := parsedArgs{PasswordEnv: name, Password: "other", PasswordGiven: true}
	err := resolvePassword(&cfg)
	if err == nil || !strings.Contains(err.Error(), "both set") {
		t.Fatalf("err = %v", err)
	}
	if cfg.Password != "other" {
		t.Fatalf("Password changed to %q on an error", cfg.Password)
	}
}

func TestResolvePasswordRejectsAnUnsetVariable(t *testing.T) {
	const name = "PPP_SSTP_TEST_PASSWORD_UNSET"
	if err := os.Unsetenv(name); err != nil {
		t.Fatal(err)
	}
	cfg := parsedArgs{PasswordEnv: name}
	err := resolvePassword(&cfg)
	if err == nil || !strings.Contains(err.Error(), "not set") {
		t.Fatalf("err = %v", err)
	}
}

// password-env with an empty name is not the same as no password-env: the
// operator asked for a password from the environment, and none can be read.
func TestResolvePasswordRejectsAnEmptyVariableName(t *testing.T) {
	cfg := parseArgs([]string{"user", "alice", "password-env", ""})
	if !cfg.PasswordEnvGiven || cfg.PasswordEnv != "" {
		t.Fatalf("given=%v name=%q", cfg.PasswordEnvGiven, cfg.PasswordEnv)
	}
	err := resolvePassword(&cfg)
	if err == nil || !strings.Contains(err.Error(), "names no variable") {
		t.Fatalf("err = %v", err)
	}

	absent := parseArgs([]string{"user", "alice"})
	if absent.PasswordEnvGiven {
		t.Fatal("no password-env argument must not be recorded as given")
	}
	if err := resolvePassword(&absent); err != nil {
		t.Fatalf("no password argument at all is not an error: %v", err)
	}
}

// A password or password-env word at the end of the arguments has no value. It
// is recorded, and is not among the ignored words, so that the helper stops and
// does not log in with an empty password.
func TestParseArgsRecordsAPasswordArgumentWithoutAValue(t *testing.T) {
	for _, name := range []string{"password", "password-env"} {
		t.Run(name, func(t *testing.T) {
			cfg := parseArgs([]string{"cert-dir", "/tmp/certs", "user", "alice", name})
			if cfg.MissingValue != name {
				t.Fatalf("MissingValue = %q", cfg.MissingValue)
			}
			if len(cfg.Ignored) != 0 {
				t.Fatalf("Ignored = %v", cfg.Ignored)
			}
			if cfg.PasswordGiven || cfg.PasswordEnvGiven {
				t.Fatalf("no value was given: password=%v password-env=%v", cfg.PasswordGiven, cfg.PasswordEnvGiven)
			}

			_, err := loadConfig([]string{"cert-dir", "/tmp/certs", "user", "alice", name}, zap.NewNop())
			if err == nil || !strings.Contains(err.Error(), "the argument "+name+" has no value") {
				t.Fatalf("err = %v", err)
			}
		})
	}

	t.Run("a value that reads as the name", func(t *testing.T) {
		cfg := parseArgs([]string{"user", "password"})
		if cfg.MissingValue != "" || cfg.User != "password" {
			t.Fatalf("MissingValue = %q, User = %q", cfg.MissingValue, cfg.User)
		}
	})

	t.Run("another last word", func(t *testing.T) {
		cfg := parseArgs([]string{"user", "alice", "nodetach"})
		if cfg.MissingValue != "" {
			t.Fatalf("MissingValue = %q", cfg.MissingValue)
		}
		if !reflect.DeepEqual(cfg.Ignored, []string{"nodetach"}) {
			t.Fatalf("Ignored = %v", cfg.Ignored)
		}
	})
}

// The single word "capabilities" is answered on standard output and starts no
// session. Every other argument list is not a query and writes nothing.
func TestAnswerQuery(t *testing.T) {
	var out bytes.Buffer
	handled, err := answerQuery([]string{"capabilities"}, &out)
	if !handled || err != nil {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
	if out.String() != "password-env\n" {
		t.Fatalf("capabilities = %q", out.String())
	}

	for _, args := range [][]string{
		nil,
		{},
		{"capabilities", "extra"},
		{"-l", "capabilities"},
		{"listen", "127.0.0.1:8443", "capabilities"},
		{"Capabilities"},
	} {
		out.Reset()
		handled, err := answerQuery(args, &out)
		if handled || err != nil {
			t.Fatalf("answerQuery(%v): handled=%v err=%v", args, handled, err)
		}
		if out.Len() != 0 {
			t.Fatalf("answerQuery(%v) wrote %q", args, out.String())
		}
	}
}

// failingWriter is a standard output that cannot be written to.
type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestAnswerQueryReportsAWriteError(t *testing.T) {
	handled, err := answerQuery([]string{"capabilities"}, failingWriter{})
	if !handled || err == nil {
		t.Fatalf("handled=%v err=%v", handled, err)
	}
}

// The words the helper does not know are logged, and an operator can put a
// password among them. The line hides it.
func TestLoadConfigLogsIgnoredArgumentsRedacted(t *testing.T) {
	core, logs := observer.New(zap.WarnLevel)
	cfg, err := loadConfig([]string{
		"cert-dir", "/tmp/certs", "user", "alice",
		"nodetach", "lac-password", "hunter2", "--api-key=hunter2",
	}, zap.New(core))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if !reflect.DeepEqual(cfg.Ignored, []string{"nodetach", "lac-password", "hunter2", "--api-key=hunter2"}) {
		t.Fatalf("Ignored = %v", cfg.Ignored)
	}

	entries := logs.FilterMessage("ignored unknown args").All()
	if len(entries) != 1 {
		t.Fatalf("%d entries, want 1", len(entries))
	}
	got := fmt.Sprint(entries[0].ContextMap()["args"])
	want := "[nodetach lac-password <redacted> --api-key=<redacted>]"
	if got != want {
		t.Fatalf("args = %s, want %s", got, want)
	}
	for _, entry := range logs.All() {
		if strings.Contains(fmt.Sprint(entry.Message, entry.ContextMap()), "hunter2") {
			t.Fatalf("the entry %q holds the password", entry.Message)
		}
	}
}

func TestLoadConfigWithoutIgnoredArgumentsLogsNothing(t *testing.T) {
	const name = "PPP_SSTP_TEST_AUTH"
	t.Setenv(name, "hunter2")
	core, logs := observer.New(zap.DebugLevel)
	cfg, err := loadConfig([]string{"cert-dir", "/tmp/certs", "user", "alice", "password-env", name}, zap.New(core))
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	if cfg.Password != "hunter2" {
		t.Fatalf("Password = %q", cfg.Password)
	}
	if logs.Len() != 0 {
		t.Fatalf("%d entries, want none", logs.Len())
	}
}

func TestLoadConfigReportsAPasswordError(t *testing.T) {
	_, err := loadConfig([]string{"user", "alice", "password-env", ""}, zap.NewNop())
	if err == nil || !strings.Contains(err.Error(), "names no variable") {
		t.Fatalf("err = %v", err)
	}
}

func TestResolvePasswordLeavesTheArgumentFormAlone(t *testing.T) {
	cfg := parsedArgs{Password: "hunter2", PasswordGiven: true}
	if err := resolvePassword(&cfg); err != nil {
		t.Fatalf("resolvePassword: %v", err)
	}
	if cfg.Password != "hunter2" {
		t.Fatalf("Password = %q", cfg.Password)
	}
}

func TestWriteCapabilities(t *testing.T) {
	var out bytes.Buffer
	if err := writeCapabilities(&out); err != nil {
		t.Fatal(err)
	}
	if out.String() != "password-env\n" {
		t.Fatalf("capabilities = %q", out.String())
	}
}

func TestRedactArgs(t *testing.T) {
	cases := []struct {
		name string
		in   []string
		want []string
	}{
		{"value in the next word", []string{"pass", "hunter2", "mtu", "1400"}, []string{"pass", redactedArg, "mtu", "1400"}},
		{"value after an equals sign", []string{"--api-key=hunter2"}, []string{"--api-key=" + redactedArg}},
		{"compound name", []string{"lac-password", "hunter2"}, []string{"lac-password", redactedArg}},
		{"a value that is also a name", []string{"user", "password", "password", "hunter2"}, []string{"user", "password", redactedArg, redactedArg}},
		{"a hidden value that looks like an assignment", []string{"password", "key=hunter2"}, []string{"password", redactedArg}},
		{"a name that only contains a secret word", []string{"passive", "noauth"}, []string{"passive", "noauth"}},
		{"a secret name as the last word", []string{"mtu", "1400", "password"}, []string{"mtu", "1400", "password"}},
		{"nothing to hide", []string{"listen", "127.0.0.1:8443"}, []string{"listen", "127.0.0.1:8443"}},
		{"pppd password", []string{"user", "alice", "password", "hunter2"}, []string{"user", "alice", "password", redactedArg}},
		{"the word after a password is kept", []string{"password", "MyPassword1", "mtu", "1400"}, []string{"password", redactedArg, "mtu", "1400"}},
		{"an assignment as its own word", []string{"set", "PPP_PASSWORD=hunter2"}, []string{"set", "PPP_PASSWORD=" + redactedArg}},
		{"the name of an environment variable", []string{"password-env", "PPP_SSTP_PASSWORD"}, []string{"password-env", redactedArg}},
		{"upper case and underscores", []string{"LAC_PASSWORD", "hunter2"}, []string{"LAC_PASSWORD", redactedArg}},
		{"leading plus", []string{"+secret", "hunter2"}, []string{"+secret", redactedArg}},
		{"an equals sign with no name", []string{"=hunter2"}, []string{"=hunter2"}},
		{"a variable name with no secret word", []string{"password-env", "PPP_SSTP_AUTH", "mss-clamp", "1360"}, []string{"password-env", redactedArg, "mss-clamp", "1360"}},
		{"a word that is a command line with a password", []string{"pty", "sstpc --user alice --password hunter2 gw.example.net", "noauth"}, []string{"pty", redactedArg, "noauth"}},
		{"a word that is a command line with an assignment", []string{"pty", "sstpc --password=hunter2 gw.example.net"}, []string{"pty", redactedArg}},
		{"a word that is a command line with no secret", []string{"pty", "sstpc --user alice gw.example.net"}, []string{"pty", "sstpc --user alice gw.example.net"}},
		{"a command line that ends in a secret name", []string{"pty", "sstpc --password", "hunter2", "noauth"}, []string{"pty", redactedArg, redactedArg, "noauth"}},
		{"a command line with an assignment first", []string{"pty", "sstpc --key=hunter2 --user alice", "noauth"}, []string{"pty", redactedArg, "noauth"}},
		{"a value with white space", []string{"password", "hunter2 and more", "mtu", "1400"}, []string{"password", redactedArg, "mtu", "1400"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			in := append([]string(nil), c.in...)
			got := redactArgs(c.in)
			if !reflect.DeepEqual(got, c.want) {
				t.Fatalf("redactArgs(%v) = %v, want %v", c.in, got, c.want)
			}
			if !reflect.DeepEqual(c.in, in) {
				t.Fatalf("the input was changed: %v", c.in)
			}
		})
	}
	if got := redactArgs(nil); len(got) != 0 {
		t.Fatalf("redactArgs(nil) = %v", got)
	}
}
