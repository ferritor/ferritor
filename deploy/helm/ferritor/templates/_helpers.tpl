{{/* The server's name: the release's. */}}
{{- define "ferritor.server" -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "ferritor.provider" -}}
{{- printf "%s-csi-provider" .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* An image by digest if given, else by tag; one of them is required. */}}
{{- define "ferritor.image" -}}
{{- $image := .image -}}
{{- if $image.digest -}}
{{- printf "%s@%s" $image.repository $image.digest -}}
{{- else -}}
{{- printf "%s:%s" $image.repository (required (printf "%s.image.tag or .digest: pin the image" .name) $image.tag) -}}
{{- end -}}
{{- end -}}

{{- define "ferritor.labels" -}}
app.kubernetes.io/instance: {{ .Release.Name | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service | quote }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | quote }}
{{- end -}}
