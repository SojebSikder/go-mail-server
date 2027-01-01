package config

import (
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/joho/godotenv"
)

// LoadDotEnv reads KEY=VALUE pairs from a .env file into the process
// environment. Variables that are already set are NOT overridden, so real
// environment variables (Docker, systemd, shell) always take precedence.
//
// The file is ENV_FILE if set, otherwise ".env" in the working directory.
// A missing default .env is not an error; a missing ENV_FILE is. It returns
// the path that was loaded, or "" if none.
func LoadDotEnv() (string, error) {
	path, explicit := os.LookupEnv("ENV_FILE")
	if !explicit || path == "" {
		path = ".env"
	}
	if err := godotenv.Load(path); err != nil {
		if errors.Is(err, fs.ErrNotExist) && !explicit {
			return "", nil
		}
		return "", fmt.Errorf("load %s: %w", path, err)
	}
	return path, nil
}
