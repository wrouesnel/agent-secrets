package agent_secrets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os/signal"

	"github.com/alecthomas/kong"
	"github.com/spf13/afero"
	"github.com/wrouesnel/ctxstdio"
	"github.com/wrouesnel/kongutil"
	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"

	"github.com/wrouesnel/agent-secrets/pkg/config"
	"github.com/wrouesnel/agent-secrets/pkg/recipe"
	"github.com/wrouesnel/agent-secrets/version"
)

// Name is the name of this subapplication.
const Name = "agent-secrets"

// CLIConfig is the root command line configuration parsed by kong.
//
// Flags are deliberately not read from environment variables: a child
// process inherits its parent's environment, and a stray variable could
// otherwise change a review decision (such as overwriting) unseen. The
// only variables read are AGENT_SECRETS_CONFIG and AGENT_SECRETS_SESSION.
type CLIConfig struct {
	Version kong.VersionFlag `help:"Show version number"`

	Logging struct {
		Level       string   `default:"warn"    help:"logging level"`
		Format      string   `default:"console" enum:"console,json"    help:"logging format (${enum})"`
		OutputPaths []string `default:"stderr"  help:"Paths to log to"`
	} `embed:"" prefix:"log-"`

	ConfigFile string `help:"Configuration file (default: $AGENT_SECRETS_CONFIG, then ~/.config/agent-secrets/config.yaml, then /etc/agent-secrets/config.yaml)"`

	Commands
}

// kongExit carries an exit code requested by kong (e.g. for --help or --version) out of the
// parser so Entrypoint can return it instead of the process exiting.
type kongExit struct {
	code int
}

// Entrypoint is the real application entrypoint. Tests call it directly to run commands as
// though from the command line; the stub main under cmd/ calls it with os.Args[1:].
func Entrypoint(ctx context.Context, args []string) (exitCode int) {
	stdOut := ctxstdio.StdOut(ctx)
	stdErr := ctxstdio.StdErr(ctx)

	defer func() {
		if r := recover(); r != nil {
			exit, ok := r.(kongExit)
			if !ok {
				panic(r)
			}
			exitCode = exit.code
		}
	}()

	var cli CLIConfig
	parser, err := kong.New(&cli,
		kong.Name(Name),
		kong.Description(version.Description),
		kong.Writers(stdOut, stdErr),
		kong.Exit(func(code int) { panic(kongExit{code: code}) }),
		kongutil.PathlibMapper(),
		kong.Vars{"version": version.Version})
	if err != nil {
		_, _ = fmt.Fprintf(stdErr, "Failure while building command line parser: %v\n", err)
		return 1
	}

	kongCtx, err := parser.Parse(args)
	parser.FatalIfErrorf(err)

	logConfig := zap.NewProductionConfig()
	var levelErr error
	if err := logConfig.Level.UnmarshalText([]byte(cli.Logging.Level)); err != nil {
		levelErr = err
	}
	logConfig.Encoding = cli.Logging.Format
	logConfig.EncoderConfig.EncodeTime = zapcore.RFC3339TimeEncoder
	if cli.Logging.Format == "console" {
		logConfig.EncoderConfig.EncodeLevel = zapcore.CapitalColorLevelEncoder
	}
	logConfig.OutputPaths = cli.Logging.OutputPaths

	logger, err := logConfig.Build()
	if err != nil {
		_, _ = io.WriteString(stdErr, "Failure while building logger\n")
		return 1
	}
	defer func() { _ = logger.Sync() }()
	defer zap.ReplaceGlobals(logger)()
	if levelErr != nil {
		logger.Error("Invalid log level", zap.Error(levelErr))
	}

	// Cancel the context on SIGINT, SIGTERM or SIGHUP, so a running child is
	// stopped and temporary files are removed before exiting.
	sigCtx, stop := signal.NotifyContext(ctx, handledSignals...)
	defer stop()

	// The configuration is read from the user's and system's directories,
	// never the working directory.
	cfg, loaded, err := config.Load(afero.NewOsFs(), cli.ConfigFile)
	if err != nil {
		logger.Debug("Could not load configuration", zap.Error(err))
		_, _ = fmt.Fprintf(stdErr, "agent-secrets: configuration: %v\n", err)
		return 1
	}
	logger.Debug("Loaded configuration", zap.Strings("files", loaded))

	// Remove file-recipe directories that a killed process left behind.
	if n := recipe.SweepStale(sigCtx, afero.NewOsFs()); n > 0 {
		logger.Info("Removed stale temporary directories", zap.Int("count", n))
	}

	app := &App{Cfg: cfg, ConfigFiles: loaded, StdOut: stdOut, StdErr: stdErr, StdIn: ctxstdio.Stdin(ctx)}
	defer app.Close()

	kongCtx.BindTo(sigCtx, (*context.Context)(nil))
	kongCtx.Bind(&cli)
	kongCtx.Bind(app)
	kongCtx.Bind(kongCtx)

	runErr := kongCtx.Run()
	var exit ExitCode
	if errors.As(runErr, &exit) {
		return int(exit)
	}
	if runErr != nil {
		logger.Debug("Error from command", zap.Error(runErr))
		_, _ = fmt.Fprintf(stdErr, "agent-secrets: %v\n", runErr)
		return 1
	}
	return 0
}
