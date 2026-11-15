{{- define "leasegate.name" -}}{{ .Release.Name }}{{- end }}

{{- define "leasegate.labels" -}}
app.kubernetes.io/name: leasegate
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end }}

{{- define "leasegate.selector" -}}
app.kubernetes.io/name: leasegate
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: {{ .component }}
{{- end }}

{{/* backend image: the per-mode digest (image.embedded.digest / image.headless.digest) wins; otherwise <tag|appVersion>-<embedded|headless> */}}
{{- define "leasegate.image" -}}
{{- $mode := ternary "embedded" "headless" (eq .Values.frontend.mode "embedded") -}}
{{- $digest := (index .Values.image $mode).digest -}}
{{- if $digest -}}
{{ .Values.image.repository }}@{{ $digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ .Values.image.tag | default .Chart.AppVersion }}-{{ $mode }}
{{- end -}}
{{- end }}

{{- define "leasegate.webImage" -}}
{{- if .Values.web.image.digest -}}
{{ .Values.web.image.repository }}@{{ .Values.web.image.digest }}
{{- else -}}
{{ .Values.web.image.repository }}:{{ .Values.web.image.tag | default .Chart.AppVersion }}
{{- end -}}
{{- end }}

{{- define "leasegate.podSecurity" -}}
runAsNonRoot: true
runAsUser: 65532
runAsGroup: 65532
seccompProfile:
  type: RuntimeDefault
{{- end }}

{{- define "leasegate.containerSecurity" -}}
allowPrivilegeEscalation: false
readOnlyRootFilesystem: true
capabilities:
  drop: ["ALL"]
{{- end }}

{{/* Environment shared by api, worker and migrate. Values only reference Secrets. */}}
{{- define "leasegate.env" -}}
- name: LEASEGATE_DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ required "database.existingSecret is required" .Values.database.existingSecret }}
      key: {{ .Values.database.urlKey }}
- name: LEASEGATE_DEX_ISSUER
  value: {{ required "dex.issuer is required" .Values.dex.issuer | quote }}
- name: LEASEGATE_DEX_CLIENT_ID
  value: {{ .Values.dex.clientId | quote }}
- name: LEASEGATE_DEX_CLIENT_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ required "dex.clientSecret.existingSecret is required" .Values.dex.clientSecret.existingSecret }}
      key: {{ .Values.dex.clientSecret.key }}
- name: LEASEGATE_DEX_REDIRECT_URL
  value: {{ required "dex.redirectUrl is required" .Values.dex.redirectUrl | quote }}
{{- end }}

{{/* Backend binary path inside the image. */}}
{{- define "leasegate.binary" -}}
{{ ternary "/leasegate" "/leasegate-headless" (eq .Values.frontend.mode "embedded") }}
{{- end }}

{{/* ServiceAccount for api/worker/web. */}}
{{- define "leasegate.sa" -}}{{ default (include "leasegate.name" .) .Values.serviceAccount.name }}{{- end }}

{{- define "leasegate.common" -}}
{{- with .Values.imagePullSecrets }}
imagePullSecrets: {{ toYaml . | nindent 2 }}
{{- end }}
automountServiceAccountToken: false
securityContext:
  {{- include "leasegate.podSecurity" . | nindent 2 }}
{{- with .Values.nodeSelector }}
nodeSelector: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations: {{ toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity: {{ toYaml . | nindent 2 }}
{{- end }}
{{- end }}
