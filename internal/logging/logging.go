package logging

import (
	"os"
	"strings"

	"go.uber.org/zap"
)

// Logger is the package-level sugared zap logger. By default it is a no-op
// logger (zap.NewNop) so that libraries that use it do not panic during tests.
// Call InitLogger() from main to replace it with a production logger.
var Logger *zap.SugaredLogger = zap.NewNop().Sugar()

// InitLogger replaces the package logger with a production-configured zap
// sugared logger. It will panic if the logger cannot be constructed which
// enforces explicit initialization in environments that expect a working
// logger.
func InitLogger() *zap.SugaredLogger {
	cfg := zap.NewProductionConfig()
	// Allow enabling debug level via LOG_LEVEL=debug for local debugging.
	if strings.ToLower(strings.TrimSpace(os.Getenv("LOG_LEVEL"))) == "debug" {
		cfg.Level = zap.NewAtomicLevelAt(zap.DebugLevel)
	}
	logger, err := cfg.Build()
	if err != nil {
		panic("logging: failed to build zap logger: " + err.Error())
	}
	sugar := logger.Sugar()
	Logger = sugar
	return sugar
}
