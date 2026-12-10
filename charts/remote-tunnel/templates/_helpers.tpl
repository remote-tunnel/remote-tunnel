{{/* Name of the release's objects, at most 63 characters. */}}
{{- define "remote-tunnel.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "remote-tunnel.server.name" -}}
{{- printf "%s-server" (include "remote-tunnel.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "remote-tunnel.operator.name" -}}
{{- printf "%s-operator" (include "remote-tunnel.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* Labels of every object; pass a dict with "ctx" and "component". */}}
{{- define "remote-tunnel.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .ctx.Chart.Name .ctx.Chart.Version | replace "+" "_" }}
app.kubernetes.io/managed-by: {{ .ctx.Release.Service }}
app.kubernetes.io/version: {{ .ctx.Chart.AppVersion | quote }}
{{ include "remote-tunnel.selectorLabels" . }}
{{- end -}}

{{- define "remote-tunnel.selectorLabels" -}}
app.kubernetes.io/name: {{ .ctx.Chart.Name }}
app.kubernetes.io/instance: {{ .ctx.Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end -}}

{{/*
Image of a binary; pass a dict with "ctx", "binary" (tunnel-server, ...) and "image"
(the component's image values). With devHostPath it is the stock image.
*/}}
{{- define "remote-tunnel.image" -}}
{{- if .ctx.Values.devHostPath.enabled -}}
{{- .ctx.Values.devHostPath.image -}}
{{- else -}}
{{- $repository := .image.repository | default (printf "%s/%s" .ctx.Values.image.registry .binary) -}}
{{- $tag := .image.tag | default .ctx.Values.image.tag | default .ctx.Chart.AppVersion -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end -}}

{{/* Path of a binary in its image; pass a dict with "ctx" and "binary". */}}
{{- define "remote-tunnel.command" -}}
{{- if .ctx.Values.devHostPath.enabled -}}
{{- printf "%s/%s" (trimSuffix "/" .ctx.Values.devHostPath.path) .binary -}}
{{- else -}}
{{- printf "/%s" .binary -}}
{{- end -}}
{{- end -}}

{{/* The volume and mount of devHostPath, when enabled. */}}
{{- define "remote-tunnel.devVolume" -}}
{{- if .Values.devHostPath.enabled }}
- name: dev-bin
  hostPath:
    path: {{ .Values.devHostPath.path }}
    type: Directory
{{- end }}
{{- end -}}

{{- define "remote-tunnel.devVolumeMount" -}}
{{- if .Values.devHostPath.enabled }}
- name: dev-bin
  mountPath: {{ .Values.devHostPath.path }}
  readOnly: true
{{- end }}
{{- end -}}

{{/* Secrets the server reads. */}}
{{- define "remote-tunnel.usersSecret" -}}
{{- .Values.server.auth.existingSecret | default (printf "%s-users" (include "remote-tunnel.server.name" .)) -}}
{{- end -}}

{{- define "remote-tunnel.hasUsers" -}}
{{- if or .Values.server.auth.existingSecret .Values.server.auth.users }}true{{ end -}}
{{- end -}}

{{- define "remote-tunnel.signingKeySecret" -}}
{{- .Values.server.signingKey.existingSecret | default (printf "%s-signing-key" (include "remote-tunnel.server.name" .)) -}}
{{- end -}}

{{/* The server's URL as seen from workspace pods. */}}
{{- define "remote-tunnel.inClusterServerURL" -}}
{{- .Values.operator.serverURL | default (printf "http://%s.%s.svc:%v" (include "remote-tunnel.server.name" .) .Release.Namespace .Values.server.service.port) -}}
{{- end -}}

{{/* Fails rendering on values that cannot work. */}}
{{- define "remote-tunnel.validate" -}}
{{- if not .Values.server.publicURL -}}
{{- fail "server.publicURL is required: the base URL under which editors and agents reach the server" -}}
{{- end -}}
{{- if or (hasKey .Values.server.service "type") (hasKey .Values.server.ingress "enabled") -}}
{{- fail "server.service.type and server.ingress.enabled were replaced by server.expose: NodePort (the default) or Ingress" -}}
{{- end -}}
{{- if not (has .Values.server.expose (list "NodePort" "Ingress")) -}}
{{- fail "server.expose must be NodePort or Ingress" -}}
{{- end -}}
{{- if and (eq .Values.server.expose "Ingress") (not .Values.server.ingress.host) -}}
{{- fail "server.ingress.host is required with server.expose Ingress" -}}
{{- end -}}
{{- if not (or (include "remote-tunnel.hasUsers" .) .Values.server.auth.tokenReview.enabled .Values.server.oidc.issuerURL) -}}
{{- fail "no one could sign in: set server.auth.users or server.auth.existingSecret, server.oidc.issuerURL, or enable server.auth.tokenReview" -}}
{{- end -}}
{{- range .Values.server.auth.users -}}
{{- if or (not .name) (lt (len (.token | default "")) 16) -}}
{{- fail "every entry of server.auth.users needs a name and a token of at least 16 characters" -}}
{{- end -}}
{{- end -}}
{{- range .Values.server.auth.users -}}
{{- if or (hasPrefix "system:" .name) (has true (include "remote-tunnel.systemGroups" .groups | fromJsonArray)) -}}
{{- fail "names and groups in server.auth.users must not start with system:, which Kubernetes reserves" -}}
{{- end -}}
{{- end -}}
{{- with .Values.server.oidc -}}
{{- if .issuerURL -}}
{{- if not .clientID -}}
{{- fail "server.oidc.clientID is required with server.oidc.issuerURL" -}}
{{- end -}}
{{- if not (or (hasPrefix "https://" .issuerURL) (and .allowInsecureIssuer (hasPrefix "http://" .issuerURL))) -}}
{{- fail "server.oidc.issuerURL must be an https:// URL (set server.oidc.allowInsecureIssuer for an http:// development provider)" -}}
{{- end -}}
{{- if and .requiredGroups (not .groupsClaim) -}}
{{- fail "server.oidc.requiredGroups needs server.oidc.groupsClaim, or no OIDC user would be admitted" -}}
{{- end -}}
{{- if not (has "openid" .scopes) -}}
{{- fail "server.oidc.scopes must include openid" -}}
{{- end -}}
{{- end -}}
{{- end -}}
{{- if and .Values.operator.enabled (not .Values.server.auth.tokenReview.enabled) -}}
{{- fail "the operator's agents authenticate with ServiceAccount tokens: enable server.auth.tokenReview" -}}
{{- end -}}
{{- end -}}

{{/* Whether the server gets a CA bundle for the OIDC issuer: non-empty when it does. */}}
{{- define "remote-tunnel.oidcCA" -}}
{{- if and .Values.server.oidc.issuerURL .Values.server.oidc.caBundle -}}true{{- end -}}
{{- end -}}

{{/* A JSON list with true for each of the given groups that starts with system:. */}}
{{- define "remote-tunnel.systemGroups" -}}
{{- $flags := list -}}
{{- range . -}}{{- $flags = append $flags (hasPrefix "system:" .) -}}{{- end -}}
{{- toJson $flags -}}
{{- end -}}
