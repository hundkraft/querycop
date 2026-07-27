# This chart has moved

The Helm chart that used to live here (`charts/queryguard/`) was
renamed to **[`charts/querycop/`](../querycop/)** as part of the
QueryGuard → Querycop rebrand.

## What to update

```bash
# Old
helm install querycop ./charts/queryguard

# New
helm install querycop ./charts/querycop
```

## Existing releases (in-place upgrade)

The renamed chart changes the default resource names
(`<release>-queryguard` → `<release>-querycop`) and the selector
label (`app: queryguard` → `app: querycop`). A Deployment's selector
is **immutable**, so a plain `helm upgrade` of a release created by
the old chart will be rejected by Kubernetes.

To upgrade in place without a destructive replace, pin the old name:

```bash
helm upgrade <release> ./charts/querycop --set nameOverride=queryguard
```

To cut over to the clean `querycop` names, do it in a maintenance
window with `helm uninstall` + `helm install` (mind PVC retention if
`persistence.auditFile` is set).

See [`docs/configuration.md` §9.4](../../docs/configuration.md) for the
full migration guide.

> This tombstone is a transitional signpost and will be removed in a
> future major version.
