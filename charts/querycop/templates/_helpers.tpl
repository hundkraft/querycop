{{/*
Name helpers for the Querycop chart.

These exist so the chart's resource names and selector labels are no
longer hardcoded to a literal. The rename from "queryguard" to
"querycop" (see internal documentation) made the literal
a liability: a Deployment's spec.selector.matchLabels is IMMUTABLE, so
a release installed under the old name cannot have its selector label
changed by `helm upgrade` — Kubernetes rejects it.

Operators upgrading an existing release in place set
`nameOverride: queryguard` so the rendered names + selector stay
byte-identical to the pre-rename chart and the upgrade succeeds.
New installs leave it unset and get clean "querycop" names.
*/}}

{{/*
querycop.name — the short app name. Defaults to "querycop"; override
with .Values.nameOverride (e.g. "queryguard" for in-place upgrades of
a release created by the old chart).
*/}}
{{- define "querycop.name" -}}
{{- default "querycop" .Values.nameOverride | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
querycop.fullname — the resource name prefix. Defaults to
"<release>-<name>"; fully overridable with .Values.fullnameOverride.
*/}}
{{- define "querycop.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "querycop.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}
