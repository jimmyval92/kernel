package logging

import (
	"log/slog"
	"os"
)

// Init configures the default slog logger based on the ENVIRONMENT env var.
// Production uses JSON output; development uses human-readable text.
func Init() {
	env := os.Getenv("ENVIRONMENT")

	var handler slog.Handler
	if env == "production" {
		handler = slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelInfo,
		})
	} else {
		handler = slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelDebug,
		})
	}

	slog.SetDefault(slog.New(handler))
}
