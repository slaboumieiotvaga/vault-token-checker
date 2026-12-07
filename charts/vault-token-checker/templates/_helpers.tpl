{{- define "vault-token-checker.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "vault-token-checker.clusterRoleName" -}}
{{- $identity := printf "%s/%s" .Release.Namespace .Release.Name -}}
{{- printf "%s-%s" (.Release.Name | trunc 50 | trimSuffix "-") ($identity | sha256sum | trunc 12) -}}
{{- end -}}
