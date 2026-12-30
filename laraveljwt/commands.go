package laraveljwt

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	jwtauth "github.com/bowerbird-si/laravel-go-jwt-auth"
	"github.com/joho/godotenv"
	laravel "go.laravel.com"
	"go.laravel.com/config"
	"go.laravel.com/console"
)

var (
	_ laravel.Command = (*SecretCommand)(nil)
	_ laravel.Command = (*GenerateCertsCommand)(nil)

	commandFiles sync.Mutex
)

// SecretCommand implements PHP's JWTGenerateSecretCommand (jwt:secret).
type SecretCommand struct {
	show, alwaysNo, force bool
	env                   string
}

// Name returns PHP's jwt:secret command name.
func (*SecretCommand) Name() string { return "jwt:secret" }

// Description describes PHP's jwt:secret command.
func (*SecretCommand) Description() string {
	return "Set the JWTAuth secret key used to sign the tokens"
}

// Flags registers the options for PHP's jwt:secret command.
func (cmd *SecretCommand) Flags(fs *flag.FlagSet) {
	fs.BoolVar(&cmd.show, "show", false, "Print the generated secret")
	fs.BoolVar(&cmd.show, "s", false, "Print the generated secret")
	fs.BoolVar(&cmd.alwaysNo, "always-no", false, "Keep an existing JWT secret")
	forceFlag(fs, &cmd.force)
	fs.StringVar(&cmd.env, "env", ".env", "Path to the dotenv file")
}

// Run generates a secret like PHP's JWTGenerateSecretCommand::handle.
func (cmd *SecretCommand) Run(ctx context.Context, c *console.Console) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if cmd.show {
		secret, err := jwtauth.GenerateSecret(64)
		if err != nil {
			return err
		}
		if _, err := io.WriteString(c.Stdout(), secret+"\n"); err != nil {
			return errors.New("could not write JWT secret to console")
		}
		return nil
	}

	commandFiles.Lock()
	defer commandFiles.Unlock()
	path := envPath(cmd.env)
	env, exists, err := readEnvFile(path)
	if err != nil {
		return err
	}
	values, err := godotenv.UnmarshalBytes(env)
	if err != nil {
		return errors.New("could not parse dotenv file")
	}
	if values["JWT_SECRET"] != "" {
		switch {
		case cmd.alwaysNo:
			return nil
		case !cmd.force:
			confirmed, err := c.Confirm(ctx, "Replace the existing JWT secret?", false)
			if err != nil {
				return err
			}
			if !confirmed {
				return errors.New("JWT secret replacement requires confirmation or --force")
			}
		}
	}

	secret, err := jwtauth.GenerateSecret(64)
	if err != nil {
		return err
	}
	data, err := updateEnv(env, map[string]string{"JWT_SECRET": secret, "JWT_ALGO": "HS256"})
	if err != nil {
		return err
	}
	return installFiles(ctx, []fileUpdate{{path: path, data: data, mode: 0o600, replace: exists}})
}

// GenerateCertsCommand implements PHP's JWTGenerateCertCommand (jwt:generate-certs).
type GenerateCertsCommand struct {
	algorithm      string
	bits, sha      int
	dir, env       string
	passphrase     jwtauth.Secret
	passphraseFile string
	force          bool
}

// Name returns PHP's jwt:generate-certs command name.
func (*GenerateCertsCommand) Name() string { return "jwt:generate-certs" }

// Description describes PHP's jwt:generate-certs command.
func (*GenerateCertsCommand) Description() string {
	return "Generate asymmetric key pairs for JWT signing"
}

// Flags registers the options for PHP's jwt:generate-certs command.
func (cmd *GenerateCertsCommand) Flags(fs *flag.FlagSet) {
	fs.StringVar(&cmd.algorithm, "algo", "rsa", "Key type (rsa, ec, or ed25519)")
	fs.IntVar(&cmd.bits, "bits", 2048, "RSA modulus size")
	fs.IntVar(&cmd.sha, "sha", 512, "Digest size for RSA or EC (256, 384, or 512)")
	fs.StringVar(&cmd.dir, "dir", "storage/certs", "Key output directory")
	fs.StringVar(&cmd.passphraseFile, "passphrase-file", "", "Read the private key passphrase from a regular file")
	fs.Func("passphrase", "Passphrase for the private key", func(value string) error {
		cmd.passphrase = jwtauth.NewSecret([]byte(value))
		return nil
	})
	forceFlag(fs, &cmd.force)
	fs.StringVar(&cmd.env, "env", ".env", "Path to the dotenv file")
}

func forceFlag(fs *flag.FlagSet, force *bool) {
	fs.BoolVar(force, "force", false, "Allow replacing existing files")
	fs.BoolVar(force, "f", false, "Allow replacing existing files")
}

// Run generates and installs a key pair, like PHP's JWTGenerateCertCommand::handle.
func (cmd *GenerateCertsCommand) Run(ctx context.Context, _ *console.Console) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	algo, err := cmd.signingAlgorithm()
	if err != nil {
		return err
	}
	commandFiles.Lock()
	defer commandFiles.Unlock()
	envPath := envPath(cmd.env)
	env, envExists, err := readEnvFile(envPath)
	if err != nil {
		return err
	}
	dir, err := filepath.Abs(cmd.dir)
	if err != nil {
		return errors.New("could not resolve JWT key directory")
	}
	stem := filepath.Join(dir, "jwt-"+cmd.algorithm+"-"+strconv.Itoa(cmd.bits))
	private, public := stem+"-private.pem", stem+"-public.pem"
	if private == envPath || public == envPath {
		return errors.New("JWT key files and dotenv must have different paths")
	}
	for _, path := range []string{private, public} {
		if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
			if err != nil {
				return errors.New("could not inspect JWT key output")
			}
			if !cmd.force {
				return errors.New("JWT key file already exists; use --force to replace it")
			}
		}
	}
	passphrase := string(cmd.passphrase.Bytes())
	if cmd.passphraseFile != "" {
		if passphrase != "" {
			return errors.New("choose one passphrase source")
		}
		data, err := readPEM(cmd.passphraseFile, "")
		if err != nil {
			return errors.New("could not read passphrase file")
		}
		passphrase = strings.TrimSuffix(strings.TrimSuffix(string(data), "\n"), "\r")
		if passphrase == "" || strings.ContainsAny(passphrase, "\r\n") {
			return errors.New("expected a single nonempty passphrase line")
		}
	}
	if envExists {
		env, err = updateEnv(env, map[string]string{
			"JWT_PRIVATE_KEY": "file://" + private, "JWT_PUBLIC_KEY": "file://" + public,
			"JWT_ALGO": string(algo), "JWT_PASSPHRASE": passphrase,
		})
		if err != nil {
			return err
		}
	}
	var opts []jwtauth.KeyGenOption
	if cmd.algorithm == "rsa" {
		opts = append(opts, jwtauth.WithRSABits(cmd.bits))
	}
	if passphrase != "" {
		opts = append(opts, jwtauth.WithPassphrase(passphrase))
	}
	privatePEM, publicPEM, err := jwtauth.GenerateKeyPair(algo, opts...)
	if err != nil {
		return err
	}
	defer clear(privatePEM)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return errors.New("could not create JWT key directory")
	}
	files := []fileUpdate{
		{path: private, data: privatePEM, mode: 0o600, replace: cmd.force},
		{path: public, data: publicPEM, mode: 0o644, replace: cmd.force},
	}
	if envExists {
		files = append(files, fileUpdate{path: envPath, data: env, mode: 0o600, replace: true})
	}
	return installFiles(ctx, files)
}

func (cmd *GenerateCertsCommand) signingAlgorithm() (jwtauth.Algorithm, error) {
	if cmd.sha != 256 && cmd.sha != 384 && cmd.sha != 512 {
		return "", errors.New("JWT digest size must be 256, 384, or 512")
	}
	switch cmd.algorithm {
	case "rsa":
		return jwtauth.Algorithm("RS" + strconv.Itoa(cmd.sha)), nil
	case "ec":
		return jwtauth.Algorithm("ES" + strconv.Itoa(cmd.sha)), nil
	case "ed25519":
		return jwtauth.EdDSA, nil
	default:
		return "", errors.New("JWT key type must be rsa, ec, or ed25519")
	}
}

func envPath(path string) string {
	if path == ".env" {
		return filepath.Join(config.Root(), path)
	}
	if absolute, err := filepath.Abs(path); err == nil {
		return absolute
	}
	return path
}

func readEnvFile(path string) ([]byte, bool, error) {
	info, err := os.Lstat(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		return nil, false, nil
	case err != nil || !info.Mode().IsRegular():
		return nil, false, errors.New("dotenv must be a readable regular file")
	}
	file, err := openRegular(path)
	if err != nil {
		return nil, false, errors.New("could not open dotenv file")
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		return nil, false, errors.New("could not read dotenv file")
	}
	return data, true, nil
}

var (
	envAssignment = regexp.MustCompile(`(?m)^[\t ]*(?:export[\t ]+)?([0-9A-Za-z_.]+)[\t ]*[=:][\t ]*`)
	envUnquoted   = regexp.MustCompile(`^[0-9A-Za-z_./:-]*$`)
)

func updateEnv(data []byte, updates map[string]string) ([]byte, error) {
	original, err := godotenv.UnmarshalBytes(data)
	if err != nil {
		return nil, errors.New("could not parse dotenv file")
	}
	lines := make(map[string]string, len(updates))
	for name, value := range updates {
		lines[name] = name + "=" + value
		switch {
		case envUnquoted.MatchString(value):
		case !strings.Contains(value, "'") && !strings.HasSuffix(value, "\\"):
			lines[name] = name + "='" + value + "'"
		default:
			lines[name], err = godotenv.Marshal(map[string]string{name: value})
			if err != nil {
				return nil, errors.New("could not encode dotenv update")
			}
		}
	}

	// Rewrite assignments in place so references to them later in the file
	// still expand. Keep unrelated comments and multiline values intact.
	var output bytes.Buffer
	seen := make(map[string]bool, len(updates))
	rest := data
	for {
		match := envAssignment.FindSubmatchIndex(rest)
		if match == nil {
			output.Write(rest)
			break
		}
		end := assignmentEnd(rest, match[1])
		name := string(rest[match[2]:match[3]])
		output.Write(rest[:match[0]])
		if line, replace := lines[name]; replace {
			output.WriteString(line + "\n")
			seen[name] = true
		} else {
			output.Write(rest[match[0]:end])
		}
		rest = rest[end:]
	}
	for _, name := range []string{"JWT_SECRET", "JWT_ALGO", "JWT_PRIVATE_KEY", "JWT_PUBLIC_KEY", "JWT_PASSPHRASE"} {
		if line, ok := lines[name]; ok && !seen[name] {
			if output.Len() != 0 && output.Bytes()[output.Len()-1] != '\n' {
				output.WriteByte('\n')
			}
			output.WriteString(line + "\n")
		}
	}

	verified, err := godotenv.UnmarshalBytes(output.Bytes())
	if err != nil {
		return nil, errors.New("could not verify dotenv update")
	}
	for name, value := range updates {
		if verified[name] != value {
			return nil, errors.New("dotenv cannot represent the proposed JWT settings")
		}
		if value != "" && config.NewEnv(verified).String(name, "") != value {
			return nil, errors.New("laravel env cannot read the proposed JWT settings unchanged")
		}
	}
	for name := range original {
		if _, retained := verified[name]; !retained {
			return nil, errors.New("could not preserve dotenv settings")
		}
	}
	return output.Bytes(), nil
}

func assignmentEnd(data []byte, start int) int {
	end := start
	if start < len(data) && (data[start] == '\'' || data[start] == '"') {
		for end = start + 1; end < len(data); end++ {
			if data[end] == data[start] && data[end-1] != '\\' {
				end++
				break
			}
		}
	}
	if i := bytes.IndexByte(data[end:], '\n'); i >= 0 {
		return end + i + 1
	}
	return len(data)
}

type fileUpdate struct {
	path, temp, backup string
	data               []byte
	mode               os.FileMode
	replace, installed bool
}

// Stage every file before changing the destination. Use links for exclusive
// creation and retain originals for rollback if a later installation fails.
func installFiles(ctx context.Context, files []fileUpdate) error {
	failure := errors.New("could not install JWT files")
	defer func() {
		for _, file := range files {
			if file.temp != "" {
				_ = os.Remove(file.temp)
			}
			if file.backup != "" {
				_ = os.Remove(file.backup)
			}
		}
	}()
	for i := range files {
		if err := files[i].stage(); err != nil {
			return failure
		}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	for i := range files {
		if err := files[i].install(); err != nil {
			for j := i - 1; j >= 0; j-- {
				if err := files[j].rollback(); err != nil {
					// Keep the backup available for manual recovery.
					files[j].backup = ""
					failure = errors.New("could not install JWT files and restore all original files")
				}
			}
			return failure
		}
	}
	return nil
}

func (file *fileUpdate) stage() error {
	dir := filepath.Dir(file.path)
	staged, err := os.CreateTemp(dir, ".jwt-staged-*")
	if err != nil {
		return err
	}
	file.temp = staged.Name()
	writeErr := staged.Chmod(file.mode)
	if writeErr == nil {
		_, writeErr = staged.Write(file.data)
	}
	if writeErr == nil {
		writeErr = staged.Sync()
	}
	if err := errors.Join(writeErr, staged.Close()); err != nil {
		return err
	}
	if !file.replace {
		return nil
	}
	info, err := os.Lstat(file.path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() {
		return errors.New("JWT destination must be a regular file")
	}
	file.backup = file.temp + ".backup"
	return os.Link(file.path, file.backup)
}

func (file *fileUpdate) install() error {
	var err error
	if file.backup != "" {
		err = os.Rename(file.temp, file.path)
	} else {
		err = os.Link(file.temp, file.path)
	}
	file.installed = err == nil
	return err
}

func (file *fileUpdate) rollback() error {
	if !file.installed {
		return nil
	}
	if file.backup != "" {
		return os.Rename(file.backup, file.path)
	}
	return os.Remove(file.path)
}
