{{- define "asg.name" -}}ai-agent-security-gateway{{- end -}}

{{- define "asg.fullname" -}}
{{- if contains "ai-agent-security-gateway" .Release.Name -}}
{{- .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-asg" .Release.Name | trunc 50 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "asg.labels" -}}
app.kubernetes.io/name: {{ include "asg.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "asg.gatewaySelector" -}}
app.kubernetes.io/name: {{ include "asg.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: gateway
{{- end -}}

{{- define "asg.proxySelector" -}}
app.kubernetes.io/name: {{ include "asg.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: egress-proxy
{{- end -}}

{{- define "asg.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end -}}

{{- define "asg.serviceAccountName" -}}
{{- if .Values.serviceAccount.create -}}{{ .Values.serviceAccount.name | default (include "asg.fullname" .) }}{{- else -}}{{ .Values.serviceAccount.name | default "default" }}{{- end -}}
{{- end -}}

{{- define "asg.validate" -}}
{{- if not .Values.existingSecret.name -}}{{- fail "existingSecret.name is required (Secret with DATABASE_URL and MCP_CURSOR_SECRET)" -}}{{- end -}}
{{- if not .Values.gateway.allowedHosts -}}{{- fail "gateway.allowedHosts is required (the externally visible host name)" -}}{{- end -}}
{{- if not .Values.gateway.allowedOrigins -}}{{- fail "gateway.allowedOrigins is required" -}}{{- end -}}
{{- if and (eq .Values.secrets.provider "vault") (not .Values.secrets.vault.addr) -}}{{- fail "secrets.vault.addr is required when secrets.provider=vault" -}}{{- end -}}
{{- if not (has .Values.secrets.provider (list "none" "vault")) -}}{{- fail "secrets.provider must be none or vault (development is refused in production)" -}}{{- end -}}
{{- if not (has .Values.adminLogin (list "oidc" "local")) -}}{{- fail "adminLogin must be oidc or local" -}}{{- end -}}
{{- end -}}

{{/* Settings shared by the gateway and the migration job. */}}
{{- define "asg.env" -}}
- name: APP_ENV
  value: production
- name: LOG_LEVEL
  value: {{ .Values.gateway.logLevel | quote }}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.databaseUrlKey }}
- name: MCP_CURSOR_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ .Values.existingSecret.name }}
      key: {{ .Values.existingSecret.cursorSecretKey }}
- name: MCP_ALLOWED_HOSTS
  value: {{ .Values.gateway.allowedHosts | toJson | quote }}
- name: MCP_ALLOWED_ORIGINS
  value: {{ .Values.gateway.allowedOrigins | toJson | quote }}
- name: UPSTREAM_ALLOWED_DESTINATIONS
  value: {{ .Values.gateway.upstreamAllowedDestinations | toJson | quote }}
- name: UPSTREAM_EGRESS_PROXY_URL
  value: {{ printf "http://%s-egress-proxy:3128" (include "asg.fullname" .) | quote }}
- name: ADMIN_LOGIN
  value: {{ .Values.adminLogin | quote }}
- name: ADMIN_SESSION_HOURS
  value: {{ .Values.adminSessionHours | quote }}
{{- with .Values.oidc }}
- name: ADMIN_OIDC_ISSUER
  value: {{ .issuer | quote }}
- name: ADMIN_OIDC_AUDIENCE
  value: {{ .audience | quote }}
- name: ADMIN_OIDC_JWKS_URL
  value: {{ .jwksUrl | quote }}
{{- end }}
{{- with .Values.adminUi }}
{{- if .clientId }}
- name: ADMIN_UI_CLIENT_ID
  value: {{ .clientId | quote }}
- name: ADMIN_UI_SCOPES
  value: {{ .scopes | quote }}
- name: ADMIN_UI_TOKEN
  value: {{ .token | quote }}
- name: ADMIN_UI_EXTRA_AUTH_PARAMS
  value: {{ .extraAuthParams | toJson | quote }}
- name: ADMIN_UI_CONNECT_SOURCES
  value: {{ .connectSources | toJson | quote }}
{{- if .authority }}
- name: ADMIN_UI_AUTHORITY
  value: {{ .authority | quote }}
{{- end }}
{{- end }}
{{- end }}
- name: SECRET_PROVIDER
  value: {{ .Values.secrets.provider | quote }}
- name: SECRET_CACHE_TTL_SECONDS
  value: {{ .Values.secrets.cacheTtlSeconds | quote }}
{{- if eq .Values.secrets.provider "vault" }}
- name: VAULT_ADDR
  value: {{ .Values.secrets.vault.addr | quote }}
- name: VAULT_KV_MOUNT
  value: {{ .Values.secrets.vault.kvMount | quote }}
- name: SECRET_PATH_PREFIX
  value: {{ .Values.secrets.vault.pathPrefix | quote }}
- name: VAULT_TOKEN_FILE
  value: {{ if .Values.secrets.vault.tokenSecretName }}/run/vault/token{{ else }}{{ .Values.secrets.vault.tokenFile }}{{ end }}
{{- if .Values.secrets.vault.namespace }}
- name: VAULT_NAMESPACE
  value: {{ .Values.secrets.vault.namespace | quote }}
{{- end }}
{{- if .Values.secrets.vault.caSecretName }}
- name: VAULT_CA_CERT_FILE
  value: /run/vault-ca/ca.crt
{{- end }}
{{- end }}
{{- if .Values.upstreamCaSecretName }}
- name: UPSTREAM_CA_BUNDLE_FILE
  value: /run/upstream-ca/ca-bundle.crt
{{- end }}
{{- range $name, $value := .Values.gateway.extraEnv }}
- name: {{ $name }}
  value: {{ $value | quote }}
{{- end }}
{{- end -}}

{{- define "asg.podSecurity" -}}
runAsNonRoot: true
runAsUser: 10001
runAsGroup: 10001
fsGroup: 10001
seccompProfile:
  type: RuntimeDefault
{{- end -}}

{{- define "asg.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: [ALL]
{{- end -}}
