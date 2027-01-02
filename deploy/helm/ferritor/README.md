# ferritor: a starter Helm chart

The server and the CSI provider of the [Kubernetes
guide](../../../docs/src/content/docs/getting-started/kubernetes.md) as a
chart: a starting point to copy into your own repository and adapt, not a
released chart. It isn't published, versioned with ferritor or kept
compatible from one commit to the next; read its templates before you use
it.

What it deploys, each part switchable:

- `server` (`server.enabled`): the server's Deployment (`Recreate`, or one
  pod at a time with `server.rollingUpdate`, the guide's security context,
  TCP probes) with the audit log's sidecar, and
  its Service (the API, the token exchange, optionally the metrics port).
- `csiProvider` (`csiProvider.enabled`): the provider's DaemonSet and its
  ConfigMap (`config.toml` and the server's CA), or one of your own
  (`csiProvider.existingConfigMap`). An edit to either is reloaded in
  place, never a restart, which would forget the refusals the providers
  remember. What the provider sets up once, the socket and the metrics,
  goes in `csiProvider.socket` and `csiProvider.metrics` instead: the pod's
  environment, so a change rolls the DaemonSet. Set in `config.toml`
  (`extraConfig`, or your ConfigMap) they take a restart (`kubectl -n
  ferritor-system rollout restart ds/ferritor-csi-provider`).

What it leaves to you, as the guide does: the databases, the certificates
and keys, the server's Secret (`server.existingSecret`, every file the
server reads, `ferritor.toml` included), the Secrets Store CSI Driver (with
a token request for your issuer's audience), init and unsealing.

```sh
helm install ferritor deploy/helm/ferritor --namespace ferritor-system \
  --set server.image.tag=1.5.4 \
  --set csiProvider.image.tag=1.5.4 \
  --set-file csiProvider.ca=ca.pem
```

- **Pin the images**: a `tag`, or better the `digest` cosign verified (the
  guide's "What you need"); the chart refuses to render with neither.
- **The release's name is the server's Service's name**, and the server's
  certificate must name that Service (`ferritor.ferritor-system.svc` for
  the release `ferritor` in `ferritor-system`), as must the provider's
  `server` and `exchange` addresses, which default to it.
- **Settings are the server's own**: `ferritor.toml` in the Secret, not
  values here. An edit to it, or a renewed certificate or CRL there, is
  reloaded in place (the configuration reference says what reloads); the
  rest takes a restart (`kubectl -n ferritor-system rollout restart
  deploy/ferritor`), and every new pod starts sealed.
- **Try a settings change on one pod first**: with
  `server.rollingUpdate.enabled` and its `probeSecret`, create a Secret
  under a new name and point `server.existingSecret` at it. The old pods
  keep the old Secret, a pod that can't start with the new one stops the
  rollout, and the old name is the way back (the guide, "Changing the
  config, one pod at a time").

`values.yaml` lists every value, with what it's for.
