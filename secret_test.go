package tokenizer

import (
	"encoding/json"
	"regexp"
	"testing"

	"github.com/alecthomas/assert/v2"
)

func TestSecretJSON(t *testing.T) {
	s := &Secret{
		ProcessorConfig: &InjectProcessorConfig{
			Token: "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB",
		},
		AuthConfig: &BearerAuthConfig{
			Digest: []byte("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"),
		},
	}
	sj, err := json.Marshal(s)
	assert.NoError(t, err)

	t.Log(string(sj))

	s2 := new(Secret)
	assert.NoError(t, json.Unmarshal(sj, s2))
	assert.Equal(t, s, s2)
}

func TestSecretJSONMultipleHostPatterns(t *testing.T) {
	s := &Secret{
		ProcessorConfig: &InjectProcessorConfig{Token: "token"},
		AuthConfig:      NewBearerAuthConfig("auth"),
		RequestValidators: []RequestValidator{
			AllowHostPattern(regexp.MustCompile(`\.example\.com$`)),
			AllowHostPattern(regexp.MustCompile(`^api\.`)),
		},
	}

	// The wire format only holds one pattern, so the other must not be dropped silently.
	_, err := json.Marshal(s)
	assert.Error(t, err)

	s.RequestValidators = s.RequestValidators[:1]
	sj, err := json.Marshal(s)
	assert.NoError(t, err)

	s2 := new(Secret)
	assert.NoError(t, json.Unmarshal(sj, s2))
	assert.Equal(t, s.RequestValidators, s2.RequestValidators)
}
