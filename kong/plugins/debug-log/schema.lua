local typedefs = require "kong.db.schema.typedefs"

return {
  name = "debug-log",
  fields = {
    { consumer = typedefs.no_consumer },
    { protocols = typedefs.protocols_http },
    { config = {
        type = "record",
        fields = {
          { path = {
              type = "string",
              required = true,
              default = "/usr/local/kong/logs/debug.log",
              description = "Caminho absoluto do arquivo onde os logs serão gravados."
            },
          },
          { reopen = {
              type = "boolean",
              default = false,
              description = "Se verdadeiro, o arquivo será reaberto antes de cada escrita (útil para logrotate)."
            },
          },
          { log_request = {
              type = "boolean",
              default = true,
              description = "Define se o corpo da requisição deve ser incluído no log."
            },
          },
          { log_response = {
              type = "boolean",
              default = true,
              description = "Define se o corpo da resposta deve ser incluído no log."
            },
          },
          { max_request_body_bytes = {
              type = "integer",
              default = 4096,
              description = "Tamanho máximo do corpo da requisição a ser lido e incluído no log (em bytes)."
            },
          },
          { max_response_body_bytes = {
              type = "integer",
              default = 8192,
              description = "Tamanho máximo do corpo da resposta a ser lido e incluído no log (em bytes)."
            },
          },
          { mask_headers = {
              type = "array",
              elements = { type = "string" },
              default = { "authorization", "cookie", "set-cookie", "proxy-authorization" },
              description = "Lista de headers cujos valores serão mascarados antes do log."
            },
          },
        },
      },
    },
  },
}
