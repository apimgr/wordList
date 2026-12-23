package swagger

import (
	"encoding/json"
	"fmt"
	"strings"
)

type openAPIPathAnnotation struct {
	Path       string
	Servers    json.RawMessage
	Operations []openAPIOperationAnnotation
}

type openAPIOperationAnnotation struct {
	Method      string
	MCPEligible bool
	Definition  json.RawMessage
}

var openAPIDocumentMetadata = json.RawMessage("{\"openapi\":\"3.0.3\",\"info\":{\"title\":\"WordList API\",\"version\":\"1.0.0\",\"description\":\"Public API for secure EFF Large Wordlist passphrase generation and lookups.\"},\"servers\":[{\"url\":\"/api/v1\"}]}")

var openAPIAnnotations = []openAPIPathAnnotation{
	{
		Path:    "/api/v1",
		Servers: json.RawMessage("[{\"url\":\"/\"}]"),
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Describe the versioned API\",\"operationId\":\"getVersionedApiRoot\",\"responses\":{\"200\":{\"description\":\"Service name, version, word count, and endpoint list\"}}}")},
		},
	},
	{
		Path:    "/api/autodiscover",
		Servers: json.RawMessage("[{\"url\":\"/\"}]"),
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Discover API and CLI releases\",\"operationId\":\"getAutodiscover\",\"description\":\"Unversioned discovery endpoint for clients that do not yet know the API version.\",\"responses\":{\"200\":{\"description\":\"API version, public origins, and CLI release metadata\"}}}")},
		},
	},
	{
		Path: "/homepage",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage(`{
  "summary": "Get validated, localized homepage content",
  "operationId": "getHomepage",
  "responses": {
    "200": {
      "description": "The localized homepage model rendered at /",
      "content": {
        "application/json": {
          "schema": {
            "type": "object",
            "required": ["ok", "data"],
            "properties": {
              "ok": {"type": "boolean", "enum": [true]},
              "data": {
                "type": "object",
                "required": ["title", "description", "sections"],
                "properties": {
                  "title": {"type": "string", "default": "wordList"},
                  "description": {"type": "string", "default": "Generate secure, memorable passphrases from 7,776 words."},
                  "sections": {
                    "type": "array",
                    "items": {
                      "type": "object",
                      "required": ["id", "title", "description", "items"],
                      "properties": {
                        "id": {"type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$"},
                        "title": {"type": "string"},
                        "description": {"type": "string"},
                        "items": {
                          "type": "array",
                          "items": {
                            "type": "object",
                            "required": ["id", "label", "url", "description"],
                            "properties": {
                              "id": {"type": "string", "pattern": "^[a-z0-9]+(?:-[a-z0-9]+)*$"},
                              "label": {"type": "string"},
                              "url": {"type": "string", "description": "Same-origin absolute path or HTTPS URL"},
                              "description": {"type": "string"}
                            }
                          }
                        }
                      }
                    }
                  }
                }
              }
            }
          }
        }
      }
    }
  }
}`)},
		},
	},
	{
		Path:    "/api/v1/cli/binaries/{binary}",
		Servers: json.RawMessage("[{\"url\":\"/\"}]"),
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Download an operator-provisioned CLI binary\",\"operationId\":\"getCLIBinary\",\"description\":\"Streams a binary whose release SHA-256 matches sha256.txt. Public by default; requires a valid bearer token when cli.binary_download.require_auth is enabled.\",\"parameters\":[{\"name\":\"binary\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"pattern\":\"^wordList-cli-[a-z0-9]+-[a-z0-9_]+(\\\\.exe)?$\"}}],\"responses\":{\"200\":{\"description\":\"CLI executable\",\"content\":{\"application/octet-stream\":{\"schema\":{\"type\":\"string\",\"format\":\"binary\"}}}},\"401\":{\"description\":\"A valid bearer token is required when downloads are protected\"},\"404\":{\"description\":\"No verified binary is available for this platform\"}}}")},
		},
	},
	{
		Path: "/",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Redirect the trailing-slash API root to the canonical root\",\"operationId\":\"getApiRoot\",\"responses\":{\"301\":{\"description\":\"Redirects to the canonical API root at /api/v1\"}}}")},
		},
	},
	{
		Path: "/random",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Select random words\",\"operationId\":\"getRandom\",\"parameters\":[{\"name\":\"count\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"default\":6,\"minimum\":1,\"maximum\":100}}],\"responses\":{\"200\":{\"description\":\"Random word list\"},\"400\":{\"description\":\"Invalid count\"}}}")},
		},
	},
	{
		Path: "/random/{count}",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Select a specified number of random words\",\"operationId\":\"getRandomByCount\",\"parameters\":[{\"name\":\"count\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":100}}],\"responses\":{\"200\":{\"description\":\"Random word list\"},\"400\":{\"description\":\"Invalid count\"}}}")},
		},
	},
	{
		Path: "/random.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Select six random words as plain text\",\"operationId\":\"getRandomTxt\",\"responses\":{\"200\":{\"description\":\"Newline-separated random words\"}}}")},
		},
	},
	{
		Path: "/random/{count}.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Select random words as plain text\",\"operationId\":\"getRandomByCountTxt\",\"parameters\":[{\"name\":\"count\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":100}}],\"responses\":{\"200\":{\"description\":\"Newline-separated random words\"},\"400\":{\"description\":\"Invalid count\"}}}")},
		},
	},
	{
		Path: "/passphrase",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Generate a secure passphrase\",\"operationId\":\"getPassphrase\",\"parameters\":[{\"name\":\"count\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"default\":6,\"minimum\":1,\"maximum\":20}},{\"name\":\"separator\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"maxLength\":8,\"default\":\"-\"}},{\"name\":\"capitalize\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\",\"default\":true}}],\"responses\":{\"200\":{\"description\":\"Generated passphrase, component words, and entropy\"},\"400\":{\"description\":\"Invalid parameters\"}}}")},
		},
	},
	{
		Path: "/passphrase/{count}",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Generate a passphrase with a specified number of words\",\"operationId\":\"getPassphraseByCount\",\"parameters\":[{\"name\":\"count\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":20}},{\"name\":\"separator\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"maxLength\":8,\"default\":\"-\"}},{\"name\":\"capitalize\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\",\"default\":true}}],\"responses\":{\"200\":{\"description\":\"Generated passphrase, component words, and entropy\"},\"400\":{\"description\":\"Invalid parameters\"}}}")},
		},
	},
	{
		Path: "/passphrase.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Generate a six-word passphrase as plain text\",\"operationId\":\"getPassphraseTxt\",\"parameters\":[{\"name\":\"separator\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"maxLength\":8,\"default\":\"-\"}},{\"name\":\"capitalize\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\",\"default\":true}}],\"responses\":{\"200\":{\"description\":\"Generated passphrase as plain text\"},\"400\":{\"description\":\"Invalid parameters\"}}}")},
		},
	},
	{
		Path: "/passphrase/{count}.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Generate a passphrase with a specified word count as plain text\",\"operationId\":\"getPassphraseByCountTxt\",\"parameters\":[{\"name\":\"count\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":20}},{\"name\":\"separator\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"maxLength\":8,\"default\":\"-\"}},{\"name\":\"capitalize\",\"in\":\"query\",\"schema\":{\"type\":\"boolean\",\"default\":true}}],\"responses\":{\"200\":{\"description\":\"Generated passphrase as plain text\"},\"400\":{\"description\":\"Invalid parameters\"}}}")},
		},
	},
	{
		Path: "/search/{query}",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Search words by prefix or substring\",\"operationId\":\"getSearchByQuery\",\"parameters\":[{\"name\":\"query\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":100}},{\"name\":\"mode\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"enum\":[\"prefix\",\"contains\"],\"default\":\"prefix\"}},{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Matching words and search metadata\"},\"400\":{\"description\":\"Invalid search parameters\"}}}")},
		},
	},
	{
		Path: "/search/{query}.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return matching words as plain text\",\"operationId\":\"getSearchByQueryTxt\",\"parameters\":[{\"name\":\"query\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":100}},{\"name\":\"mode\",\"in\":\"query\",\"schema\":{\"type\":\"string\",\"enum\":[\"prefix\",\"contains\"],\"default\":\"prefix\"}},{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Newline-separated matching words\"},\"400\":{\"description\":\"Invalid search parameters\"}}}")},
		},
	},
	{
		Path: "/words",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"List words with pagination\",\"operationId\":\"getWords\",\"parameters\":[{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Paginated word list and page metadata\"},\"400\":{\"description\":\"Invalid pagination parameters\"}}}")},
		},
	},
	{
		Path: "/words.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return a page of words as plain text\",\"operationId\":\"getWordsTxt\",\"parameters\":[{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Newline-separated word page\"},\"400\":{\"description\":\"Invalid pagination parameters\"}}}")},
		},
	},
	{
		Path: "/dice/{code}",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Look up a dice code\",\"operationId\":\"getDiceByCode\",\"parameters\":[{\"name\":\"code\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"pattern\":\"^[1-6]{5}$\"}}],\"responses\":{\"200\":{\"description\":\"Word for dice code\"},\"404\":{\"description\":\"Unknown dice code\"}}}")},
		},
	},
	{
		Path: "/dice/{code}.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return the word for a dice code as plain text\",\"operationId\":\"getDiceByCodeTxt\",\"parameters\":[{\"name\":\"code\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"pattern\":\"^[1-6]{5}$\"}}],\"responses\":{\"200\":{\"description\":\"Word for dice code\"},\"404\":{\"description\":\"Unknown dice code\"}}}")},
		},
	},
	{
		Path: "/letters/{letter}",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"List words beginning with a letter\",\"operationId\":\"getLettersByLetter\",\"parameters\":[{\"name\":\"letter\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z]$\"}},{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Matching words and pagination metadata\"},\"400\":{\"description\":\"Invalid letter or pagination parameters\"}}}")},
		},
	},
	{
		Path: "/letters/{letter}.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return words beginning with a letter as plain text\",\"operationId\":\"getLettersByLetterTxt\",\"parameters\":[{\"name\":\"letter\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"pattern\":\"^[A-Za-z]$\"}},{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Newline-separated matching words\"},\"400\":{\"description\":\"Invalid letter or pagination parameters\"}}}")},
		},
	},
	{
		Path: "/lengths/{length}",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"List words with a specified length\",\"operationId\":\"getLengthsByLength\",\"parameters\":[{\"name\":\"length\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":100}},{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Matching words and pagination metadata\"},\"400\":{\"description\":\"Invalid length or pagination parameters\"}}}")},
		},
	},
	{
		Path: "/lengths/{length}.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return words with a specified length as plain text\",\"operationId\":\"getLengthsByLengthTxt\",\"parameters\":[{\"name\":\"length\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":100}},{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Newline-separated matching words\"},\"400\":{\"description\":\"Invalid length or pagination parameters\"}}}")},
		},
	},
	{
		Path: "/stats",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return word-list statistics\",\"operationId\":\"getStats\",\"responses\":{\"200\":{\"description\":\"Dataset statistics\"}}}")},
		},
	},
	{
		Path: "/letters",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"List available starting letters\",\"operationId\":\"getLetters\",\"parameters\":[{\"name\":\"page\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"default\":1}},{\"name\":\"limit\",\"in\":\"query\",\"schema\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":250,\"default\":250}}],\"responses\":{\"200\":{\"description\":\"Available letters and pagination metadata\"},\"400\":{\"description\":\"Invalid pagination parameters\"}}}")},
		},
	},
	{
		Path: "/count",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return the word count\",\"operationId\":\"getCount\",\"responses\":{\"200\":{\"description\":\"Word count\"}}}")},
		},
	},
	{
		Path: "/count.txt",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return the word count as plain text\",\"operationId\":\"getCountTxt\",\"responses\":{\"200\":{\"description\":\"Word count\"}}}")},
		},
	},
	{
		Path: "/server/healthz",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Service health\",\"operationId\":\"getServerHealthz\",\"responses\":{\"200\":{\"description\":\"Service health status\"},\"503\":{\"description\":\"A required core health check failed; the response reports unhealthy status and public-safe check values\"}}}")},
		},
	},
	{
		Path: "/server/reports/{name}",
		Operations: []openAPIOperationAnnotation{
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Receive a browser security report\",\"operationId\":\"postServerBrowserReport\",\"description\":\"Public browser report intake. csp accepts legacy application/csp-report and modern application/reports+json; error accepts application/json; nel, default, deprecation, intervention, and crash accept application/reports+json. Valid and malformed supported payloads return an empty 204. The configured CSP reports_sample_rate samples CSP violation processing; unsampled reports are silently discarded. Per-IP minute and burst limits share counters across report routes and return an empty 429 with Retry-After.\",\"parameters\":[{\"name\":\"name\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"enum\":[\"csp\",\"nel\",\"default\",\"deprecation\",\"intervention\",\"crash\",\"error\"]}}],\"requestBody\":{\"required\":true,\"content\":{\"application/csp-report\":{\"schema\":{\"type\":\"object\"}},\"application/reports+json\":{\"schema\":{\"type\":\"array\",\"items\":{\"type\":\"object\"}}},\"application/json\":{\"schema\":{\"type\":\"object\"}}}},\"responses\":{\"204\":{\"description\":\"Report accepted, sampled out, or malformed payload discarded; empty body\"},\"404\":{\"description\":\"Unknown report route; canonical JSON error envelope\"},\"405\":{\"description\":\"Method not allowed; canonical JSON error envelope\"},\"415\":{\"description\":\"Unsupported media type; canonical JSON error envelope\"},\"429\":{\"description\":\"Per-IP limit exceeded; Retry-After header and empty body\"}}}")},
		},
	},
	{
		Path: "/server/auth/check",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Check a bearer token\",\"operationId\":\"checkServerAuth\",\"description\":\"Machine-only endpoint. Validates operator and owner tokens without echoing the credential. Failed credentials share per-IP, existing-token-prefix, and server-wide sliding-window budgets; valid tokens are not blocked by the prefix or global budgets.\",\"parameters\":[{\"name\":\"Authorization\",\"in\":\"header\",\"required\":true,\"schema\":{\"type\":\"string\"},\"example\":\"Bearer token\"}],\"responses\":{\"200\":{\"description\":\"Valid token kind: operator or owner\"},\"401\":{\"description\":\"Missing, invalid, revoked, or expired token\"},\"429\":{\"description\":\"Authentication failure budget exceeded; Retry-After is set\"}}}")},
		},
	},
	{
		Path: "/server/about",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"About WordList\",\"operationId\":\"getServerAbout\",\"responses\":{\"200\":{\"description\":\"About page content\"}}}")},
		},
	},
	{
		Path: "/server/help",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"WordList help\",\"operationId\":\"getServerHelp\",\"description\":\"Returns the configured Markdown content for the request language, falling back to default and then the first configured language, together with the translated title and registered help links.\",\"responses\":{\"200\":{\"description\":\"Localized help content in the standard success envelope\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"ok\",\"data\"],\"properties\":{\"ok\":{\"type\":\"boolean\",\"example\":true},\"data\":{\"type\":\"object\",\"required\":[\"title\",\"content\",\"format\",\"pages\"],\"properties\":{\"title\":{\"type\":\"string\"},\"content\":{\"type\":\"string\",\"description\":\"Markdown source resolved for the request language\"},\"format\":{\"type\":\"string\",\"enum\":[\"markdown\"]},\"pages\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"required\":[\"title\",\"path\"],\"properties\":{\"title\":{\"type\":\"string\"},\"path\":{\"type\":\"string\"}}}}}}}}}}}}}")},
		},
	},
	{
		Path: "/server/help/mcp",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Get live MCP connection instructions\",\"operationId\":\"getServerHelpMcp\",\"description\":\"Returns the request-resolved MCP endpoint and aliases, Bearer authentication note, current OpenAPI-derived tool names and descriptions, and WordList-specific usage guidance.\",\"responses\":{\"200\":{\"description\":\"MCP connection details in the standard success envelope\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"properties\":{\"ok\":{\"type\":\"boolean\"},\"data\":{\"type\":\"object\",\"required\":[\"enabled\",\"url\",\"aliases\",\"auth\",\"tools\",\"project\"],\"properties\":{\"enabled\":{\"type\":\"boolean\"},\"url\":{\"type\":\"string\",\"format\":\"uri\"},\"aliases\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"format\":\"uri\"}},\"auth\":{\"type\":\"object\",\"properties\":{\"scheme\":{\"type\":\"string\",\"enum\":[\"Bearer\"]}}},\"tools\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\"},\"description\":{\"type\":\"string\"}}}},\"project\":{\"type\":\"string\"}}}}}}}}}}")},
		},
	},
	{
		Path: "/server/privacy",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Privacy information\",\"operationId\":\"getServerPrivacy\",\"responses\":{\"200\":{\"description\":\"Configured privacy facts, localized built-in policy sections, consent and CCPA state\"}}}")},
		},
	},
	{
		Path: "/server/terms",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Terms of use\",\"operationId\":\"getServerTerms\",\"responses\":{\"200\":{\"description\":\"Terms page content\"}}}")},
		},
	},
	{
		Path: "/server/dpo",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Return configured data protection contact details\",\"operationId\":\"getServerDpo\",\"description\":\"The email is the configured DPO address, falling back to the general contact address. The administrator address is never exposed. The privacy URL is resolved for the current request.\",\"responses\":{\"200\":{\"description\":\"DPO contact in the standard success envelope\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"ok\",\"data\"],\"properties\":{\"ok\":{\"type\":\"boolean\",\"enum\":[true]},\"data\":{\"type\":\"object\",\"required\":[\"name\",\"email\",\"privacy_url\"],\"properties\":{\"name\":{\"type\":\"string\"},\"email\":{\"type\":\"string\"},\"privacy_url\":{\"type\":\"string\",\"format\":\"uri\"}}}}}}}}}}")},
		},
	},
	{
		Path: "/server/contact",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Describe the contact form and issue anti-spam tokens\",\"operationId\":\"getServerContact\",\"description\":\"Returns type-specific field descriptors, a fresh single-use form token, and a fresh simple CAPTCHA challenge. Include a valid security_id query value to offer security-report mode.\",\"parameters\":[{\"name\":\"security_id\",\"in\":\"query\",\"required\":false,\"schema\":{\"type\":\"string\",\"maxLength\":16}}],\"responses\":{\"200\":{\"description\":\"Contact form metadata and anti-spam challenge\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"ok\",\"data\"],\"properties\":{\"ok\":{\"type\":\"boolean\",\"enum\":[true]},\"data\":{\"type\":\"object\",\"required\":[\"types\",\"fields\",\"captcha\",\"form_token\",\"security_url\",\"abuse_email\"],\"properties\":{\"types\":{\"type\":\"array\",\"items\":{\"type\":\"string\",\"enum\":[\"abuse\",\"dmca\",\"privacy\",\"security\"]}},\"fields\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"required\":[\"name\",\"type\",\"required\",\"max_length\"],\"properties\":{\"name\":{\"type\":\"string\"},\"type\":{\"type\":\"string\"},\"required\":{\"type\":\"boolean\"},\"max_length\":{\"type\":\"integer\",\"nullable\":true},\"required_when\":{\"type\":\"object\",\"nullable\":true},\"max_length_when\":{\"type\":\"array\",\"nullable\":true},\"values\":{\"type\":\"array\",\"items\":{\"type\":\"string\"}}}}},\"captcha\":{\"type\":\"object\",\"required\":[\"provider\",\"captcha_id\",\"question\"],\"properties\":{\"provider\":{\"type\":\"string\",\"enum\":[\"simple\"]},\"captcha_id\":{\"type\":\"string\"},\"question\":{\"type\":\"string\"}}},\"form_token\":{\"type\":\"string\"},\"security_url\":{\"type\":\"string\"},\"abuse_email\":{\"type\":\"string\"}}}}}}}},\"503\":{\"description\":\"Contact form storage is unavailable\"}}}")},
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Submit or confirm a contact report\",\"operationId\":\"postServerContact\",\"description\":\"POST JSON with the fields described by GET. The first call uses step=submit (the default), a valid form_token, and exactly one CAPTCHA proof; it returns a review_token without delivery. After confirm_after_seconds, repeat the business fields with step=confirm, review_token, and confirmed=true. A confirmed security report is encrypted and stored and returns its tracking_id even when SMTP is unavailable. When SMTP is ready, the maintainer notification contains only encrypted report content and the researcher receives a content-free status link. Other report types return 503 until delivery is configured. The website honeypot field is omitted from the JSON API.\",\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"type\",\"name\",\"email\",\"form_token\"],\"properties\":{\"step\":{\"type\":\"string\",\"enum\":[\"submit\",\"confirm\"]},\"type\":{\"type\":\"string\",\"enum\":[\"abuse\",\"dmca\",\"privacy\",\"security\"]},\"name\":{\"type\":\"string\",\"maxLength\":100},\"email\":{\"type\":\"string\",\"format\":\"email\",\"maxLength\":254},\"subject\":{\"type\":\"string\",\"maxLength\":200},\"message\":{\"type\":\"string\",\"maxLength\":5000},\"reported_url\":{\"type\":\"string\",\"maxLength\":2048},\"reason\":{\"type\":\"string\"},\"copyrighted_work\":{\"type\":\"string\",\"maxLength\":2000},\"good_faith\":{\"type\":\"boolean\"},\"accuracy\":{\"type\":\"boolean\"},\"signature\":{\"type\":\"string\",\"maxLength\":100},\"request_kind\":{\"type\":\"string\"},\"researcher_gpg\":{\"type\":\"string\",\"maxLength\":16384},\"component\":{\"type\":\"string\",\"maxLength\":255},\"endpoint\":{\"type\":\"string\",\"maxLength\":2048},\"severity\":{\"type\":\"string\",\"enum\":[\"critical\",\"high\",\"medium\",\"low\",\"informational\"]},\"vulnerability_summary\":{\"type\":\"string\",\"maxLength\":200},\"steps\":{\"type\":\"string\",\"maxLength\":10000},\"impact\":{\"type\":\"string\",\"maxLength\":5000},\"suggested_fix\":{\"type\":\"string\",\"maxLength\":5000},\"cve_requested\":{\"type\":\"boolean\"},\"timeline_days\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":365},\"credit_preference\":{\"type\":\"string\",\"enum\":[\"name\",\"handle\",\"no\",\"anon\"]},\"credit_handle\":{\"type\":\"string\",\"maxLength\":100},\"coordinated_disclosure\":{\"type\":\"boolean\"},\"app_version\":{\"type\":\"string\",\"maxLength\":64},\"commit_hash\":{\"type\":\"string\",\"maxLength\":64},\"timestamp\":{\"type\":\"string\",\"maxLength\":40},\"request_user_agent\":{\"type\":\"string\",\"maxLength\":512},\"security_id\":{\"type\":\"string\",\"maxLength\":16},\"form_token\":{\"type\":\"string\"},\"captcha_id\":{\"type\":\"string\"},\"captcha_answer\":{\"type\":\"string\"},\"review_token\":{\"type\":\"string\"},\"confirmed\":{\"type\":\"boolean\"}},\"additionalProperties\":false}}}},\"responses\":{\"200\":{\"description\":\"Review step or accepted security report\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"ok\",\"data\"],\"properties\":{\"ok\":{\"type\":\"boolean\",\"enum\":[true]},\"data\":{\"type\":\"object\",\"properties\":{\"review\":{\"type\":\"object\",\"properties\":{\"type\":{\"type\":\"string\"},\"email\":{\"type\":\"string\"},\"subject\":{\"type\":\"string\"}}},\"review_token\":{\"type\":\"string\"},\"confirm_after_seconds\":{\"type\":\"integer\"},\"tracking_id\":{\"type\":\"string\"},\"form_token\":{\"type\":\"string\"}}}}}}},\"400\":{\"description\":\"Invalid contact data, token, CAPTCHA, or confirmation\"},\"503\":{\"description\":\"Report delivery or encrypted storage is unavailable\"}}}}")},
		},
	},
	{
		Path: "/server/security",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Return public security reporting information\",\"operationId\":\"getServerSecurity\",\"responses\":{\"200\":{\"description\":\"Ordered contacts and request-resolved public security URLs\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"properties\":{\"ok\":{\"type\":\"boolean\",\"enum\":[true]},\"data\":{\"type\":\"object\",\"required\":[\"contacts\",\"expires\",\"pgp\",\"policy_url\",\"thanks_url\",\"report_url\",\"thanks\"],\"properties\":{\"contacts\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"required\":[\"type\",\"value\"],\"properties\":{\"type\":{\"type\":\"string\",\"enum\":[\"github\",\"contact_form\",\"email\"]},\"value\":{\"type\":\"string\"}}}},\"expires\":{\"type\":\"string\",\"format\":\"date-time\"},\"pgp\":{\"type\":\"object\",\"required\":[\"available\",\"url\",\"fingerprint\"],\"properties\":{\"available\":{\"type\":\"boolean\"},\"url\":{\"type\":\"string\",\"format\":\"uri\",\"nullable\":true},\"fingerprint\":{\"type\":\"string\",\"nullable\":true}}},\"policy_url\":{\"type\":\"string\",\"format\":\"uri\"},\"thanks_url\":{\"type\":\"string\",\"format\":\"uri\"},\"report_url\":{\"type\":\"string\",\"format\":\"uri\"},\"thanks\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"required\":[\"credit\",\"severity\",\"disclosed_on\"],\"properties\":{\"credit\":{\"type\":\"string\"},\"severity\":{\"type\":\"string\",\"enum\":[\"critical\",\"high\",\"medium\",\"low\",\"informational\"]},\"disclosed_on\":{\"type\":\"string\",\"format\":\"date\"}}}}}}}}}}}}}")},
		},
	},
	{
		Path: "/server/security/policy",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"Read the coordinated disclosure policy\",\"operationId\":\"getServerSecurityPolicy\",\"responses\":{\"200\":{\"description\":\"Markdown disclosure policy\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"ok\",\"data\"],\"properties\":{\"ok\":{\"type\":\"boolean\",\"enum\":[true]},\"data\":{\"type\":\"object\",\"required\":[\"policy\"],\"properties\":{\"policy\":{\"type\":\"string\"}}}}}}}}}}")},
		},
	},
	{
		Path: "/server/security/thanks",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", MCPEligible: true, Definition: json.RawMessage("{\"summary\":\"List acknowledged security researchers\",\"operationId\":\"getServerSecurityThanks\",\"responses\":{\"200\":{\"description\":\"Disclosure acknowledgments, newest first\",\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"ok\",\"data\"],\"properties\":{\"ok\":{\"type\":\"boolean\",\"enum\":[true]},\"data\":{\"type\":\"object\",\"required\":[\"entries\"],\"properties\":{\"entries\":{\"type\":\"array\",\"items\":{\"type\":\"object\",\"required\":[\"credit\",\"severity\",\"disclosed_on\"],\"properties\":{\"credit\":{\"type\":\"string\"},\"severity\":{\"type\":\"string\",\"enum\":[\"critical\",\"high\",\"medium\",\"low\",\"informational\"]},\"disclosed_on\":{\"type\":\"string\",\"format\":\"date\"}}}}}}}}}}}}}")},
		},
	},
	{
		Path: "/server/swagger",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"OpenAPI document\",\"operationId\":\"getServerSwagger\",\"responses\":{\"200\":{\"description\":\"OpenAPI JSON\"}}}")},
		},
	},
	{
		Path: "/server/graphql",
		Operations: []openAPIOperationAnnotation{
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Execute a GraphQL query\",\"operationId\":\"postServerGraphql\",\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"query\"],\"properties\":{\"query\":{\"type\":\"string\",\"maxLength\":4096}}}}}},\"responses\":{\"200\":{\"description\":\"GraphQL response\"},\"400\":{\"description\":\"Invalid request or unsupported field\"}}}")},
		},
	},
	{
		Path: "/server/mcp",
		Operations: []openAPIOperationAnnotation{
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Connect an authenticated MCP client\",\"operationId\":\"postServerMcp\",\"description\":\"Stateless Streamable HTTP endpoint for Model Context Protocol revision 2026-07-28. Requires an Authorization bearer token and MCP-Protocol-Version, Mcp-Method, and JSON-RPC _meta protocol-version headers. Token management operations are not exposed as tools.\",\"parameters\":[{\"name\":\"Authorization\",\"in\":\"header\",\"required\":true,\"schema\":{\"type\":\"string\"}},{\"name\":\"MCP-Protocol-Version\",\"in\":\"header\",\"required\":true,\"schema\":{\"type\":\"string\",\"enum\":[\"2026-07-28\"]}},{\"name\":\"Mcp-Method\",\"in\":\"header\",\"required\":true,\"schema\":{\"type\":\"string\"}},{\"name\":\"Mcp-Name\",\"in\":\"header\",\"required\":false,\"description\":\"Required for tools/call, resources/read, and prompts/get; must equal params.name or params.uri.\",\"schema\":{\"type\":\"string\"}}],\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"jsonrpc\",\"method\",\"_meta\"],\"properties\":{\"jsonrpc\":{\"type\":\"string\",\"enum\":[\"2.0\"]},\"id\":{\"oneOf\":[{\"type\":\"string\"},{\"type\":\"number\"}],\"nullable\":true},\"method\":{\"type\":\"string\"},\"params\":{\"type\":\"object\"},\"_meta\":{\"type\":\"object\",\"required\":[\"io.modelcontextprotocol/protocolVersion\"],\"properties\":{\"io.modelcontextprotocol/protocolVersion\":{\"type\":\"string\",\"enum\":[\"2026-07-28\"]}}}}}}}},\"responses\":{\"200\":{\"description\":\"JSON-RPC result\"},\"400\":{\"description\":\"Invalid JSON-RPC request, header mismatch, or unsupported protocol version\"},\"401\":{\"description\":\"A valid bearer token is required\"},\"403\":{\"description\":\"Origin is not allowed\"},\"404\":{\"description\":\"Unknown MCP method\"},\"405\":{\"description\":\"POST only\"}}}")},
		},
	},
	{
		Path: "/server/preferences/tokens/primary",
		Operations: []openAPIOperationAnnotation{
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Issue an anonymous owner primary token\",\"operationId\":\"postServerPreferencesTokensPrimary\",\"description\":\"Creates a new owner and returns the raw primary token once. API authentication reads only the Authorization bearer header; cookies are ignored. A caller with a valid bearer token receives a conflict.\",\"parameters\":[{\"name\":\"Authorization\",\"in\":\"header\",\"required\":false,\"description\":\"Optional bearer token. A valid existing token prevents issuing a second owner token.\",\"schema\":{\"type\":\"string\"}}],\"responses\":{\"201\":{\"description\":\"New primary owner token in the standard success envelope\"},\"401\":{\"description\":\"The supplied bearer token is invalid\"},\"409\":{\"description\":\"A valid bearer token is already present\"},\"503\":{\"description\":\"Token storage is unavailable\"}}}")},
			{Method: "delete", Definition: json.RawMessage("{\"summary\":\"Revoke the primary owner token and delete the owner\",\"operationId\":\"deleteServerPreferencesTokensPrimary\",\"description\":\"Requires the primary token in the Authorization bearer header and confirmation with its last four characters. Cookies are ignored.\",\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"confirm\"],\"properties\":{\"confirm\":{\"type\":\"string\",\"minLength\":4,\"maxLength\":4}}}}}},\"responses\":{\"200\":{\"description\":\"Counts of tokens and resources deleted\"},\"400\":{\"description\":\"Confirmation failed\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"}}}")},
		},
	},
	{
		Path: "/server/preferences/tokens/primary/reveal",
		Operations: []openAPIOperationAnnotation{
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Reveal the primary owner token\",\"operationId\":\"postServerPreferencesTokensPrimaryReveal\",\"description\":\"Requires the primary token in the Authorization bearer header. Cookies are ignored.\",\"responses\":{\"200\":{\"description\":\"Primary token in the standard success envelope\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"},\"404\":{\"description\":\"Token not found\"}}}")},
		},
	},
	{
		Path: "/server/preferences/tokens/primary/rotate",
		Operations: []openAPIOperationAnnotation{
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Rotate the primary owner token\",\"operationId\":\"postServerPreferencesTokensPrimaryRotate\",\"description\":\"Replaces the primary token in place. Requires the primary token in the Authorization bearer header; cookies are ignored.\",\"responses\":{\"200\":{\"description\":\"Replacement token in the standard success envelope\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"}}}")},
		},
	},
	{
		Path: "/server/preferences/tokens",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"List primary and linked token metadata\",\"operationId\":\"getServerPreferencesTokens\",\"description\":\"Requires the primary bearer token. Cookies are ignored. Raw token values are never included.\",\"responses\":{\"200\":{\"description\":\"Masked primary and linked token metadata\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"}}}")},
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Create a linked token\",\"operationId\":\"postServerPreferencesTokens\",\"description\":\"Requires the primary bearer token. Returns the raw linked token once.\",\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"required\":[\"name\"],\"properties\":{\"name\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64},\"expires\":{\"type\":\"string\",\"enum\":[\"never\",\"7d\",\"30d\",\"90d\",\"1y\"]},\"expires_on\":{\"type\":\"string\",\"format\":\"date\"}}}}}},\"responses\":{\"201\":{\"description\":\"New linked token\"},\"400\":{\"description\":\"Invalid name or expiry\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"},\"409\":{\"description\":\"Duplicate name or linked-token limit reached\"}}}")},
		},
	},
	{
		Path: "/server/preferences/tokens/{id}/reveal",
		Operations: []openAPIOperationAnnotation{
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Reveal a linked token\",\"operationId\":\"postServerPreferencesTokensByIdReveal\",\"description\":\"Requires the primary bearer token. Cookies are ignored.\",\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"format\":\"uuid\"}}],\"responses\":{\"200\":{\"description\":\"Linked token in the standard success envelope\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"},\"404\":{\"description\":\"Linked token not found\"}}}")},
		},
	},
	{
		Path: "/server/preferences/tokens/{id}/rotate",
		Operations: []openAPIOperationAnnotation{
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Rotate a linked token in place\",\"operationId\":\"postServerPreferencesTokensByIdRotate\",\"description\":\"Keeps the token ID, name, and expiry. Requires the primary bearer token.\",\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"format\":\"uuid\"}}],\"responses\":{\"200\":{\"description\":\"Replacement linked token\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"},\"404\":{\"description\":\"Linked token not found\"}}}")},
		},
	},
	{
		Path: "/server/preferences/tokens/{id}",
		Operations: []openAPIOperationAnnotation{
			{Method: "patch", Definition: json.RawMessage("{\"summary\":\"Rename a linked token or change its expiry\",\"operationId\":\"patchServerPreferencesTokensById\",\"description\":\"Requires the primary bearer token. Send name, expires, or expires_on.\",\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"format\":\"uuid\"}}],\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"properties\":{\"name\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64},\"expires\":{\"type\":\"string\",\"enum\":[\"never\",\"7d\",\"30d\",\"90d\",\"1y\"]},\"expires_on\":{\"type\":\"string\",\"format\":\"date\"}}}}}},\"responses\":{\"200\":{\"description\":\"Updated masked linked-token metadata\"},\"400\":{\"description\":\"Invalid update\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"},\"404\":{\"description\":\"Linked token not found\"},\"409\":{\"description\":\"Duplicate name\"}}}")},
			{Method: "delete", Definition: json.RawMessage("{\"summary\":\"Revoke a linked token\",\"operationId\":\"deleteServerPreferencesTokensById\",\"description\":\"Requires the primary bearer token. Revocation is permanent.\",\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,\"schema\":{\"type\":\"string\",\"format\":\"uuid\"}}],\"responses\":{\"200\":{\"description\":\"Revoked token identifier and status\"},\"401\":{\"description\":\"Missing or invalid primary token\"},\"403\":{\"description\":\"A linked token cannot manage tokens\"},\"404\":{\"description\":\"Linked token not found\"}}}")},
		},
	},
	{
		Path: "/server/preferences",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Read browser preferences\",\"operationId\":\"getServerPreferences\",\"responses\":{\"200\":{\"description\":\"Current theme and language preferences\"}}}")},
			{Method: "post", Definition: json.RawMessage("{\"summary\":\"Update browser preferences\",\"operationId\":\"postServerPreferences\",\"requestBody\":{\"required\":true,\"content\":{\"application/json\":{\"schema\":{\"type\":\"object\",\"description\":\"Partial update. In addition to theme and lang, project-specific string preferences use wordList_pref_{key}; unrecognized names are ignored. Preference cookies are written only when this browser has accepted the Preferences cookie category.\",\"properties\":{\"theme\":{\"type\":\"string\",\"enum\":[\"dark\",\"light\",\"auto\"]},\"lang\":{\"type\":\"string\",\"enum\":[\"en\",\"de\",\"es\",\"fr\",\"it\",\"ar\"]}},\"additionalProperties\":{\"type\":\"string\",\"minLength\":1,\"maxLength\":64}}}}},\"responses\":{\"200\":{\"description\":\"Resulting theme, lang and prefs, with applied and ignored request field names; consent_required is true when missing consent blocked valid writes\"},\"400\":{\"description\":\"No valid preference values supplied\"}}}")},
		},
	},
	{
		Path: "/server/preferences/sync",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Export browser preferences\",\"operationId\":\"getServerPreferencesSync\",\"responses\":{\"200\":{\"description\":\"Current preferences, a shareable URL, and a short import code\"}}}")},
		},
	},
	{
		Path: "/server/preferences/sync/import",
		Operations: []openAPIOperationAnnotation{
			{Method: "get", Definition: json.RawMessage("{\"summary\":\"Import browser preferences\",\"operationId\":\"getServerPreferencesSyncImport\",\"parameters\":[{\"name\":\"code\",\"in\":\"query\",\"required\":false,\"schema\":{\"type\":\"string\",\"maxLength\":128}},{\"name\":\"theme\",\"in\":\"query\",\"required\":false,\"schema\":{\"type\":\"string\",\"enum\":[\"dark\",\"light\",\"auto\"]}},{\"name\":\"lang\",\"in\":\"query\",\"required\":false,\"schema\":{\"type\":\"string\",\"enum\":[\"en\",\"de\",\"es\",\"fr\",\"it\",\"ar\"]}}],\"responses\":{\"200\":{\"description\":\"Applied and ignored preference fields\"},\"400\":{\"description\":\"Invalid import code\"}}}")},
		},
	},
}

// OpenAPISource serializes the code annotations into the generator's input document.
func OpenAPISource() ([]byte, error) {
	var document map[string]json.RawMessage
	if err := json.Unmarshal(openAPIDocumentMetadata, &document); err != nil {
		return nil, fmt.Errorf("decode OpenAPI document metadata: %w", err)
	}
	paths := make(map[string]json.RawMessage, len(openAPIAnnotations))
	for _, annotation := range openAPIAnnotations {
		item := make(map[string]json.RawMessage, len(annotation.Operations)+1)
		if len(annotation.Servers) != 0 {
			item["servers"] = annotation.Servers
		}
		for _, operation := range annotation.Operations {
			method := strings.ToLower(operation.Method)
			if !supportedMethods[strings.ToUpper(method)] {
				return nil, fmt.Errorf("OpenAPI annotation %s has unsupported method %q", annotation.Path, operation.Method)
			}
			if len(operation.Definition) == 0 || !json.Valid(operation.Definition) {
				return nil, fmt.Errorf("OpenAPI annotation %s %s has invalid operation data", method, annotation.Path)
			}
			if _, exists := item[method]; exists {
				return nil, fmt.Errorf("OpenAPI annotation %s %s is duplicated", method, annotation.Path)
			}
			definition, err := addAnnotatedResponseSchema(operation.Definition)
			if err != nil {
				return nil, fmt.Errorf("add OpenAPI response schema for %s %s: %w", method, annotation.Path, err)
			}
			if operation.MCPEligible {
				var operationDefinition map[string]json.RawMessage
				if err := json.Unmarshal(definition, &operationDefinition); err != nil {
					return nil, fmt.Errorf("decode OpenAPI annotation %s %s: %w", method, annotation.Path, err)
				}
				if _, exists := operationDefinition["x-mcpEligible"]; exists {
					return nil, fmt.Errorf("OpenAPI annotation %s %s duplicates MCP eligibility metadata", method, annotation.Path)
				}
				operationDefinition["x-mcpEligible"] = json.RawMessage("true")
				encodedDefinition, marshalErr := json.Marshal(operationDefinition)
				if marshalErr != nil {
					return nil, fmt.Errorf("encode OpenAPI annotation %s %s: %w", method, annotation.Path, marshalErr)
				}
				definition = encodedDefinition
			}
			item[method] = definition
		}
		if len(item) == 0 {
			return nil, fmt.Errorf("OpenAPI annotation %s has no operations", annotation.Path)
		}
		encoded, err := json.Marshal(item)
		if err != nil {
			return nil, fmt.Errorf("encode OpenAPI annotation %s: %w", annotation.Path, err)
		}
		paths[annotation.Path] = encoded
	}
	encoded, err := json.Marshal(paths)
	if err != nil {
		return nil, fmt.Errorf("encode OpenAPI path annotations: %w", err)
	}
	document["paths"] = encoded
	result, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode OpenAPI document annotations: %w", err)
	}
	return result, nil
}

func addAnnotatedResponseSchema(definition json.RawMessage) (json.RawMessage, error) {
	var operation map[string]json.RawMessage
	if err := json.Unmarshal(definition, &operation); err != nil {
		return nil, err
	}
	var operationID string
	if err := json.Unmarshal(operation["operationId"], &operationID); err != nil {
		return definition, nil
	}
	if schema, ok := openAPIDataSchemas[operationID]; ok {
		if _, paginated := openAPIPaginatedOperations[operationID]; paginated {
			return withPaginatedJSONResponseSchema(definition, schema)
		}
		return withJSONResponseSchema(definition, schema, false)
	}
	if _, ok := openAPITextResponses[operationID]; ok {
		return withTextResponseSchema(definition)
	}
	if operationID == "getServerSwagger" {
		return withRawJSONResponseSchema(definition, json.RawMessage(`{"type":"object","required":["openapi","info","paths"],"properties":{"openapi":{"type":"string"},"info":{"type":"object","required":["title","version"],"properties":{"title":{"type":"string"},"version":{"type":"string"},"description":{"type":"string"}}},"servers":{"type":"array","items":{"type":"object","properties":{"url":{"type":"string"}}}},"paths":{"type":"object","additionalProperties":{"type":"object"}}},"additionalProperties":true}`))
	}
	return definition, nil
}

var openAPIDataSchemas = map[string]json.RawMessage{
	"getVersionedApiRoot":            json.RawMessage(`{"type":"object","required":["service","version","word_count","endpoints"],"properties":{"service":{"type":"string"},"version":{"type":"string"},"word_count":{"type":"integer"},"endpoints":{"type":"array","items":{"type":"string"}}}}`),
	"getAutodiscover":                json.RawMessage(`{"type":"object","required":["name","version","api","urls","cli_versions","cli_min_version"],"properties":{"name":{"type":"string"},"version":{"type":"string"},"api":{"type":"object","required":["current_version"],"properties":{"current_version":{"type":"string"}}},"urls":{"type":"array","items":{"type":"string"}},"cli_versions":{"type":"object","additionalProperties":{"type":"object","required":["version","sha256"],"properties":{"version":{"type":"string"},"sha256":{"type":"string"}}}},"cli_min_version":{"type":"string"},"onion":{"type":"string"},"i2p":{"type":"string"}}}`),
	"getRandom":                      json.RawMessage(`{"type":"object","required":["count","words"],"properties":{"count":{"type":"integer"},"words":{"type":"array","items":{"type":"string"}}}}`),
	"getRandomByCount":               json.RawMessage(`{"type":"object","required":["count","words"],"properties":{"count":{"type":"integer"},"words":{"type":"array","items":{"type":"string"}}}}`),
	"getPassphrase":                  json.RawMessage(`{"type":"object","required":["passphrase","entropy_bits","words","word_count","separator","capitalized"],"properties":{"passphrase":{"type":"string"},"entropy_bits":{"type":"number"},"words":{"type":"array","items":{"type":"string"}},"word_count":{"type":"integer"},"separator":{"type":"string"},"capitalized":{"type":"boolean"}}}`),
	"getPassphraseByCount":           json.RawMessage(`{"type":"object","required":["passphrase","entropy_bits","words","word_count","separator","capitalized"],"properties":{"passphrase":{"type":"string"},"entropy_bits":{"type":"number"},"words":{"type":"array","items":{"type":"string"}},"word_count":{"type":"integer"},"separator":{"type":"string"},"capitalized":{"type":"boolean"}}}`),
	"getSearchByQuery":               json.RawMessage(`{"type":"object","required":["query","mode","count","total","words","limited"],"properties":{"query":{"type":"string"},"mode":{"type":"string"},"count":{"type":"integer"},"total":{"type":"integer"},"words":{"type":"array","items":{"type":"string"}},"limited":{"type":"boolean"}}}`),
	"getWords":                       json.RawMessage(`{"type":"object","required":["words","count","total"],"properties":{"words":{"type":"array","items":{"type":"string"}},"count":{"type":"integer"},"total":{"type":"integer"}}}`),
	"getDiceByCode":                  json.RawMessage(`{"type":"object","required":["dice","word"],"properties":{"dice":{"type":"string"},"word":{"type":"string"}}}`),
	"getLettersByLetter":             json.RawMessage(`{"type":"object","required":["letter","count","total","words"],"properties":{"letter":{"type":"string"},"count":{"type":"integer"},"total":{"type":"integer"},"words":{"type":"array","items":{"type":"string"}}}}`),
	"getLengthsByLength":             json.RawMessage(`{"type":"object","required":["length","count","total","words"],"properties":{"length":{"type":"integer"},"count":{"type":"integer"},"total":{"type":"integer"},"words":{"type":"array","items":{"type":"string"}}}}`),
	"getStats":                       json.RawMessage(`{"type":"object","required":["total_words","min_length","max_length","average_length","most_common_letter","most_common_length","letters_count","lengths_count"],"properties":{"total_words":{"type":"integer"},"min_length":{"type":"integer"},"max_length":{"type":"integer"},"average_length":{"type":"number"},"most_common_letter":{"type":"string"},"most_common_length":{"type":"integer"},"letters_count":{"type":"object","additionalProperties":{"type":"integer"}},"lengths_count":{"type":"object","additionalProperties":{"type":"integer"}}}}`),
	"getLetters":                     json.RawMessage(`{"type":"object","required":["letters","count","total"],"properties":{"letters":{"type":"array","items":{"type":"string"}},"count":{"type":"integer"},"total":{"type":"integer"}}}`),
	"getCount":                       json.RawMessage(`{"type":"object","required":["count"],"properties":{"count":{"type":"integer"}}}`),
	"getServerHealthz":               json.RawMessage(`{"type":"object","required":["project","status","version","go_version","build","uptime","mode","timestamp","features","checks","stats"],"properties":{"project":{"type":"object","required":["name","tagline","description"],"properties":{"name":{"type":"string"},"tagline":{"type":"string"},"description":{"type":"string"}}},"status":{"type":"string"},"pending_restart":{"type":"boolean"},"restart_reason":{"type":"array","items":{"type":"string"}},"maintenance":{"type":"object","required":["reason","message","guidance","since","self_healing"],"properties":{"reason":{"type":"string"},"message":{"type":"string"},"guidance":{"type":"array","items":{"type":"string"}},"since":{"type":"string"},"self_healing":{"type":"object","required":["enabled","exhausted","attempts","last_attempt","next_attempt"],"properties":{"enabled":{"type":"boolean"},"exhausted":{"type":"boolean"},"attempts":{"type":"integer"},"last_attempt":{"type":"string","nullable":true},"next_attempt":{"type":"string","nullable":true}}}},"nullable":true},"version":{"type":"string"},"go_version":{"type":"string"},"build":{"type":"object","required":["commit","date"],"properties":{"commit":{"type":"string"},"date":{"type":"string"}}},"uptime":{"type":"string"},"mode":{"type":"string"},"timestamp":{"type":"string","format":"date-time"},"features":{"type":"object","required":["tor","i2p","cache","geoip","passphrase_generation","word_list"],"properties":{"tor":{"type":"object"},"i2p":{"type":"object"},"cache":{"type":"object","properties":{"fallback":{"type":"boolean"}}},"geoip":{"type":"string"},"passphrase_generation":{"type":"boolean"},"word_list":{"type":"boolean"}}},"checks":{"type":"object","additionalProperties":{"type":"string"}},"stats":{"type":"object","required":["requests_total","requests_24h","active_connections"],"properties":{"requests_total":{"type":"integer"},"requests_24h":{"type":"integer"},"active_connections":{"type":"integer"}},"additionalProperties":{"type":"integer"}}}}`),
	"checkServerAuth":                json.RawMessage(`{"type":"object","required":["kind"],"properties":{"kind":{"type":"string","enum":["operator","owner"]}}}`),
	"getServerAbout":                 json.RawMessage(`{"type":"object","required":["title","content","format"],"properties":{"title":{"type":"string"},"content":{"type":"string"},"format":{"type":"string"}}}`),
	"getServerPrivacy":               json.RawMessage(`{"type":"object","required":["summary","cookies","data","tracking","retention","third_party","ccpa","content"],"properties":{"summary":{"type":"object","required":["data_stored_on_server","data_sold","user_control"],"properties":{"data_stored_on_server":{"type":"boolean"},"data_sold":{"type":"boolean"},"user_control":{"type":"boolean"}}},"cookies":{"type":"object","properties":{"essential":{"type":"object","required":["enabled","description"],"properties":{"enabled":{"type":"boolean"},"description":{"type":"string"}}},"preferences":{"type":"object","required":["enabled","description"],"properties":{"enabled":{"type":"boolean"},"description":{"type":"string"}}},"analytics":{"type":"object","required":["enabled","description"],"properties":{"enabled":{"type":"boolean"},"description":{"type":"string"}}}}},"data":{"type":"object","properties":{"sold":{"type":"boolean"},"stored_on_server":{"type":"boolean"},"sharing":{"type":"array","items":{"type":"object","required":["condition","when","data"],"properties":{"condition":{"type":"string"},"when":{"type":"string"},"data":{"type":"string"}}}}}},"tracking":{"type":"object","properties":{"enabled":{"type":"boolean"},"type":{"type":"string"},"type_name":{"type":"string"}}},"retention":{"type":"object","properties":{"period":{"type":"string"},"export_available":{"type":"boolean"},"deletion_available":{"type":"boolean"}}},"third_party":{"type":"object","properties":{"services":{"type":"array","items":{"type":"object","required":["name","purpose","data_sent","policy_url"],"properties":{"name":{"type":"string"},"purpose":{"type":"string"},"data_sent":{"type":"string"},"policy_url":{"type":"string"}}}}}},"ccpa":{"type":"object","properties":{"applicable":{"type":"boolean"},"opt_out_url":{"type":"string"},"user_opted_out":{"type":"boolean"}}},"content":{"type":"object","required":["consent_message","data_collection","data_usage","data_security","operator_extension","operator_format"],"properties":{"consent_message":{"type":"string"},"data_collection":{"type":"string"},"data_usage":{"type":"string"},"data_security":{"type":"string"},"operator_extension":{"type":"string"},"operator_format":{"type":"string"}}}}}`),
	"getServerTerms":                 json.RawMessage(`{"type":"object","required":["title","content","format"],"properties":{"title":{"type":"string"},"content":{"type":"string"},"format":{"type":"string"}}}`),
	"getServerPreferencesTokens":     json.RawMessage(`{"type":"object","required":["primary","linked","max_linked"],"properties":{"primary":{"type":"object","nullable":true,"additionalProperties":true},"linked":{"type":"array","items":{"type":"object","required":["id","name","kind","scope","token_masked","created_at","last_used_at","expires_at","status"],"properties":{"id":{"type":"string"},"name":{"type":"string"},"kind":{"type":"string"},"scope":{"type":"string"},"token_masked":{"type":"string"},"created_at":{"type":"string","format":"date-time"},"last_used_at":{"type":"string","format":"date-time","nullable":true},"expires_at":{"type":"string","format":"date-time","nullable":true},"status":{"type":"string"}}}},"max_linked":{"type":"integer"}}}`),
	"getServerPreferences":           json.RawMessage(`{"type":"object","required":["theme","lang","prefs"],"properties":{"theme":{"type":"string"},"lang":{"type":"string"},"prefs":{"type":"object","additionalProperties":{"type":"string"}}}}`),
	"getServerPreferencesSync":       json.RawMessage(`{"type":"object","required":["theme","lang","prefs","url","code"],"properties":{"theme":{"type":"string"},"lang":{"type":"string"},"prefs":{"type":"object","additionalProperties":{"type":"string"}},"url":{"type":"string","format":"uri"},"code":{"type":"string"}}}`),
	"getServerPreferencesSyncImport": json.RawMessage(`{"type":"object","required":["theme","lang","prefs","applied","ignored"],"properties":{"theme":{"type":"string"},"lang":{"type":"string"},"prefs":{"type":"object","additionalProperties":{"type":"string"}},"applied":{"type":"array","items":{"type":"string"}},"ignored":{"type":"array","items":{"type":"string"}},"consent_required":{"type":"boolean"}}}`),
}

var openAPIPaginatedOperations = map[string]struct{}{
	"getSearchByQuery": {}, "getWords": {}, "getLettersByLetter": {},
	"getLengthsByLength": {}, "getLetters": {},
}

var openAPITextResponses = map[string]struct{}{
	"getRandomTxt": {}, "getRandomByCountTxt": {}, "getPassphraseTxt": {}, "getPassphraseByCountTxt": {},
	"getSearchByQueryTxt": {}, "getWordsTxt": {}, "getDiceByCodeTxt": {}, "getLettersByLetterTxt": {},
	"getLengthsByLengthTxt": {}, "getCountTxt": {},
}

func withJSONResponseSchema(definition, dataSchema json.RawMessage, raw bool) (json.RawMessage, error) {
	if raw {
		return withRawJSONResponseSchema(definition, dataSchema)
	}
	var data any
	if err := json.Unmarshal(dataSchema, &data); err != nil {
		return nil, err
	}
	envelope, err := json.Marshal(map[string]any{
		"type": "object", "required": []string{"ok", "data"},
		"properties": map[string]any{"ok": map[string]any{"type": "boolean", "enum": []bool{true}}, "data": data},
	})
	if err != nil {
		return nil, err
	}
	return withRawJSONResponseSchema(definition, envelope)
}

func withPaginatedJSONResponseSchema(definition, dataSchema json.RawMessage) (json.RawMessage, error) {
	var data any
	if err := json.Unmarshal(dataSchema, &data); err != nil {
		return nil, err
	}
	envelope := json.RawMessage(`{"type":"object","required":["ok","data","pagination"],"properties":{"ok":{"type":"boolean","enum":[true]},"data":`)
	encodedData, err := json.Marshal(data)
	if err != nil {
		return nil, err
	}
	encoded := append(append([]byte(nil), envelope...), encodedData...)
	encoded = append(encoded, []byte(`,"pagination":{"type":"object","required":["page","limit","total","pages"],"properties":{"page":{"type":"integer"},"limit":{"type":"integer"},"total":{"type":"integer"},"pages":{"type":"integer"}}}}}`)...)
	return withRawJSONResponseSchema(definition, encoded)
}

func withTextResponseSchema(definition json.RawMessage) (json.RawMessage, error) {
	return setResponseSchema(definition, "text/plain", json.RawMessage(`{"type":"string"}`))
}

func withRawJSONResponseSchema(definition, schema json.RawMessage) (json.RawMessage, error) {
	return setResponseSchema(definition, "application/json", schema)
}

func setResponseSchema(definition json.RawMessage, mediaType string, schema json.RawMessage) (json.RawMessage, error) {
	var operation map[string]json.RawMessage
	if err := json.Unmarshal(definition, &operation); err != nil {
		return nil, err
	}
	var responses map[string]json.RawMessage
	if err := json.Unmarshal(operation["responses"], &responses); err != nil {
		return nil, err
	}
	response, exists := responses["200"]
	if !exists {
		return definition, nil
	}
	var responseObject map[string]json.RawMessage
	if err := json.Unmarshal(response, &responseObject); err != nil {
		return nil, err
	}
	var content map[string]json.RawMessage
	if len(responseObject["content"]) != 0 {
		if err := json.Unmarshal(responseObject["content"], &content); err != nil {
			return nil, err
		}
	}
	if content == nil {
		content = make(map[string]json.RawMessage)
	}
	if _, exists := content[mediaType]; exists {
		return definition, nil
	}
	content[mediaType] = json.RawMessage(`{"schema":` + string(schema) + `}`)
	encodedContent, err := json.Marshal(content)
	if err != nil {
		return nil, err
	}
	responseObject["content"] = encodedContent
	encodedResponse, err := json.Marshal(responseObject)
	if err != nil {
		return nil, err
	}
	responses["200"] = encodedResponse
	encodedResponses, err := json.Marshal(responses)
	if err != nil {
		return nil, err
	}
	operation["responses"] = encodedResponses
	return json.Marshal(operation)
}
