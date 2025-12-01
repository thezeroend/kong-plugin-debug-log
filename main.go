package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/Kong/go-pdk"
	"github.com/Kong/go-pdk/server"
	"github.com/golang-jwt/jwt/v5"
)

const Priority = 3000

// Config representa a configuração do plugin.
type Config struct{}

// New é usado pelo Go PDK para criar a instância de config do plugin.
func New() interface{} { return &Config{} }

// Estruturas para JWKS
type jwks struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kid string `json:"kid"`
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// Configuração do Auth0
const (
	auth0Issuer = "https://dev-2d3lbhylxrtlb5zg.us.auth0.com/"
	jwksURL     = auth0Issuer + ".well-known/jwks.json"
)

// Cache de JWKS (em memória)
var (
	jwksCache     = make(map[string]*rsa.PublicKey) // kid -> chave pública
	jwksCacheMu   sync.RWMutex
	jwksLastFetch time.Time
	jwksTTL       = 5 * time.Minute
	httpClient    = &http.Client{Timeout: 5 * time.Second}
)

// Access é chamado na fase de "access" do Kong (antes de encaminhar ao upstream).
func (conf *Config) Access(kong *pdk.PDK) {
	// Marca início em ns (estilo time.Now().UnixNano)
	startNs := time.Now().UnixNano()
	_ = kong.Ctx.SetShared("auth0_start_ns", float64(startNs))

	authHeader, err := kong.Request.GetHeader("authorization")
	if err != nil {
		unauthorized(kong, "Erro ao ler header Authorization")
		return
	}
	if authHeader == "" {
		unauthorized(kong, "Authorization header ausente")
		return
	}
	if !strings.HasPrefix(strings.ToLower(authHeader), "bearer ") {
		unauthorized(kong, "Authorization deve usar esquema Bearer")
		return
	}

	tokenString := strings.TrimSpace(authHeader[len("Bearer "):])
	if tokenString == "" {
		unauthorized(kong, "Token JWT vazio")
		return
	}

	// Função usada pelo jwt.Parse para obter a chave pública a partir do token
	keyFunc := func(token *jwt.Token) (interface{}, error) {
		// Garante que o algoritmo é RS256
		if token.Method.Alg() != jwt.SigningMethodRS256.Alg() {
			return nil, fmt.Errorf("algoritmo inválido: %v (esperado RS256)", token.Method.Alg())
		}

		// Pega o kid do header do JWT
		kidVal, ok := token.Header["kid"]
		if !ok {
			return nil, fmt.Errorf("header kid ausente")
		}
		kid, ok := kidVal.(string)
		if !ok {
			return nil, fmt.Errorf("kid inválido")
		}

		keyStartNs := time.Now().UnixNano()
		pubkey, err := getRSAPublicKeyForKid(kid)
		keyDurationNs := time.Now().UnixNano() - keyStartNs

		_ = kong.Ctx.SetShared("auth0_key_lookup_ns", float64(keyDurationNs))
		_ = kong.Ctx.SetShared("auth0_key_lookup_ms", float64(keyDurationNs)/1e6)

		if err != nil {
			return nil, err
		}
		return pubkey, nil
	}

	// Medir tempo de validação do token (jwt.Parse)
	parseStartNs := time.Now().UnixNano()
	token, err := jwt.Parse(tokenString, keyFunc, jwt.WithIssuer(auth0Issuer))
	parseDurationNs := time.Now().UnixNano() - parseStartNs

	_ = kong.Ctx.SetShared("auth0_token_validation_ns", float64(parseDurationNs))
	_ = kong.Ctx.SetShared("auth0_token_validation_ms", float64(parseDurationNs)/1e6)

	if err != nil {
		unauthorized(kong, fmt.Sprintf("Token inválido: %v", err))
		return
	}
	if !token.Valid {
		unauthorized(kong, "Token inválido")
		return
	}

	// Lê tempos do ctx para devolver em headers (igual plugin Lua)
	keyNs, _ := kong.Ctx.GetSharedFloat("auth0_key_lookup_ns")
	valNs, _ := kong.Ctx.GetSharedFloat("auth0_token_validation_ns")

	if keyNs > 0 {
		_ = kong.Response.SetHeader("X-Auth-KeyLookup-Ns", fmt.Sprintf("%.0f", keyNs))
		_ = kong.Response.SetHeader("X-Auth-KeyLookup-Ms", fmt.Sprintf("%.6f", keyNs/1e6))
	}
	if valNs > 0 {
		_ = kong.Response.SetHeader("X-Auth-Validation-Ns", fmt.Sprintf("%.0f", valNs))
		_ = kong.Response.SetHeader("X-Auth-Validation-Ms", fmt.Sprintf("%.6f", valNs/1e6))
	}

	// Se chegou aqui, o token é válido -> segue fluxo normal.
}

// Log é chamado no final da requisição (fase log).
// Aqui calculamos o tempo total e logamos também tempos de validação e chave.
func (conf *Config) Log(kong *pdk.PDK) {
	startNsFloat, err := kong.Ctx.GetSharedFloat("auth0_start_ns")
	if err != nil || startNsFloat <= 0 {
		return
	}
	startNs := int64(startNsFloat)
	nowNs := time.Now().UnixNano()
	requestDurationNs := nowNs - startNs
	requestDurationMs := float64(requestDurationNs) / 1e6

	keyNs, _ := kong.Ctx.GetSharedFloat("auth0_key_lookup_ns")
	valNs, _ := kong.Ctx.GetSharedFloat("auth0_token_validation_ns")

	keyMs := -1.0
	if keyNs > 0 {
		keyMs = keyNs / 1e6
	}
	valMs := -1.0
	if valNs > 0 {
		valMs = valNs / 1e6
	}

	kong.Log.Info(fmt.Sprintf(
		"auth0-rs256-go timings request_time_ms=%.3f request_time_ns=%d key_lookup_ms=%.6f key_lookup_ns=%.0f token_validation_ms=%.6f token_validation_ns=%.0f",
		requestDurationMs, requestDurationNs,
		keyMs, keyNs,
		valMs, valNs,
	))
}

// unauthorized envia resposta 401 e interrompe a requisição.
func unauthorized(kong *pdk.PDK, msg string) {
	body := fmt.Sprintf(`{"error": "unauthorized", "message": "%s"}`, escapeJSON(msg))
	headers := map[string][]string{
		"Content-Type": {"application/json"},
	}

	kong.Response.Exit(401, []byte(body), headers)
}

// escapeJSON simples pra não quebrar o JSON em caso de aspas e barra.
func escapeJSON(s string) string {
	s = strings.ReplaceAll(s, `\`, `\\`)
	s = strings.ReplaceAll(s, `"`, `\"`)
	return s
}

// getRSAPublicKeyForKid busca a chave pública RSA para o kid informado,
// usando cache em memória com TTL.
func getRSAPublicKeyForKid(kid string) (*rsa.PublicKey, error) {
	// 1) Tenta pegar do cache se ainda estiver dentro do TTL
	jwksCacheMu.RLock()
	key, ok := jwksCache[kid]
	fetchTime := jwksLastFetch
	jwksCacheMu.RUnlock()

	if ok && time.Since(fetchTime) < jwksTTL {
		return key, nil
	}

	// 2) Atualiza JWKS
	if err := refreshJWKS(); err != nil {
		return nil, fmt.Errorf("falha ao atualizar JWKS: %w", err)
	}

	// 3) Tenta de novo com o cache atualizado
	jwksCacheMu.RLock()
	defer jwksCacheMu.RUnlock()

	key, ok = jwksCache[kid]
	if !ok {
		return nil, fmt.Errorf("kid %s não encontrado na JWKS", kid)
	}
	return key, nil
}

// refreshJWKS baixa a JWKS do Auth0 e atualiza o cache em memória.
func refreshJWKS() error {
	resp, err := httpClient.Get(jwksURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("status inesperado ao buscar JWKS: %d", resp.StatusCode)
	}

	var jwksData jwks
	if err := json.NewDecoder(resp.Body).Decode(&jwksData); err != nil {
		return err
	}

	tmpCache := make(map[string]*rsa.PublicKey)

	for _, k := range jwksData.Keys {
		if k.Kty != "RSA" {
			continue
		}

		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil {
			return fmt.Errorf("erro ao decodificar N: %w", err)
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil {
			return fmt.Errorf("erro ao decodificar E: %w", err)
		}

		// Converte E (expoente) de bytes para int (big-endian)
		var eInt int
		if len(eBytes) < 4 {
			eBytesPadded := make([]byte, 4)
			copy(eBytesPadded[4-len(eBytes):], eBytes)
			eInt = int(binary.BigEndian.Uint32(eBytesPadded))
		} else {
			eInt = int(binary.BigEndian.Uint32(eBytes))
		}

		pubKey := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: eInt,
		}

		// Sanity check: tenta serializar a chave pra garantir que é válida
		if _, err := x509.MarshalPKIXPublicKey(pubKey); err != nil {
			return fmt.Errorf("erro ao validar chave RSA: %w", err)
		}

		tmpCache[k.Kid] = pubKey
	}

	// Atualiza o cache global
	jwksCacheMu.Lock()
	jwksCache = tmpCache
	jwksLastFetch = time.Now()
	jwksCacheMu.Unlock()

	return nil
}

func main() {
	// "1.0" = versão do plugin
	// 0    = porta (0 => usa a porta que o Kong passar via env)
	server.StartServer(New, "1.0", Priority)
}
