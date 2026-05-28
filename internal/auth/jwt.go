package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type ContextKey string

const CustomerIDKey ContextKey = "customer_id"

// jwtSecretBytes holds the HS256 signing key, loaded from JWT_SECRET env var
var jwtSecretBytes []byte

func init() {
	secret := os.Getenv("JWT_SECRET")
	env := os.Getenv("ENVIRONMENT")

	if secret == "" {
		if env == "production" {
			slog.Error("JWT_SECRET must be set in production")
			os.Exit(1)
		}
		// Development: generate random key per boot (invalidates tokens on restart)
		devKey := make([]byte, 32)
		rand.Read(devKey)
		secret = "ok-dev-" + hex.EncodeToString(devKey)
		slog.Warn("JWT_SECRET not set, using random development key (tokens invalidated on restart)")
	} else if len(secret) < 32 {
		if env == "production" {
			slog.Error("JWT_SECRET must be at least 32 characters in production", "length", len(secret))
			os.Exit(1)
		}
		slog.Warn("JWT_SECRET is shorter than 32 characters", "length", len(secret))
	}

	jwtSecretBytes = []byte(secret)
}

type Claims struct {
	CustomerID string `json:"customer_id"`
	Email      string `json:"email"`
	Role       string `json:"role"`
	jwt.RegisteredClaims
}

func GenerateToken(customerID, email, role string) (string, error) {
	return GenerateTokenWithTTL(customerID, email, role, 24*time.Hour)
}

// GenerateTokenWithTTL issues a JWT with a custom expiry. Used by the public
// playground to issue short-lived (1h) ephemeral tokens.
func GenerateTokenWithTTL(customerID, email, role string, ttl time.Duration) (string, error) {
	claims := Claims{
		CustomerID: customerID,
		Email:      email,
		Role:       role,
		RegisteredClaims: jwt.RegisteredClaims{
			Issuer:    "kernel",
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(ttl)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}

	t := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return t.SignedString(jwtSecretBytes)
}

func ValidateToken(tokenStr string) (*Claims, error) {
	t, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, errors.New("unexpected signing method")
		}
		return jwtSecretBytes, nil
	})
	if err != nil {
		return nil, err
	}
	c, ok := t.Claims.(*Claims)
	if !ok || !t.Valid {
		return nil, errors.New("invalid token")
	}
	if c.Issuer != "kernel" {
		return nil, errors.New("invalid token issuer")
	}
	return c, nil
}

// AuthMiddleware protects routes by requiring a valid JWT and injecting the customer_id into context
func AuthMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Authorization, Content-Type")
		if r.Method == http.MethodOptions {
			return
		}

		authHeader := r.Header.Get("Authorization")
		if !strings.HasPrefix(authHeader, "Bearer ") {
			http.Error(w, "Authentication required", http.StatusUnauthorized)
			return
		}

		tokenStr := strings.TrimPrefix(authHeader, "Bearer ")
		claims, err := ValidateToken(tokenStr)
		if err != nil {
			http.Error(w, "Invalid token", http.StatusUnauthorized)
			return
		}

		ctx := context.WithValue(r.Context(), CustomerIDKey, claims.CustomerID)
		next(w, r.WithContext(ctx))
	}
}
