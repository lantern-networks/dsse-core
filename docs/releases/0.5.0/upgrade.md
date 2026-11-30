# Moving from 0.4.3

0.5.0 is installed on new machines. From 0.5.0 a deployment keeps its registrations in a
different form, and no step carries the earlier form over.

## Servers

- On a machine installed by 0.4.3 or earlier, `dsse-install -upgrade` with the 0.5.0
  installer says that the machine cannot be moved and changes nothing.
- Install 0.5.0 on new machines with `-up` and the published `release-manifest.json`, as
  [Deployment](../../deployment.md#run-the-order-with--up) describes, and register the
  organizations, Sites, rules and devices again.
- A plan written for 0.4.3 needs one addition: where the deployment's revocation lists are
  published (`deployment_crl_origins`), or `"deployment_crl_not_published": true`. The
  published plans show the first.
- A deployment made with 0.5.0 is moved to later releases with `dsse-install -upgrade`, one
  machine at a time; see [Operations](../../operations.md).

## Endpoints

Remove the 0.4.3 agent, then install the 0.5.0 package with the new deployment's setup
files.

- **macOS.** Run `dsse-uninstall`, then trust the new deployment's root
  ([Trust the deployment root](../../macos-agent.md#trust-the-deployment-root)) and install
  the 0.5.0 package with the new organization's files beside it.
- **Windows.** Remove the agent from Settings or with `msiexec /x`, then install the 0.5.0
  MSI with the new organization's files beside it. To replace an installed agent with a
  later package instead, start the installer from an administrator prompt.

## Behaviour that changes

- **Tool-call decisions.** `POST /decisions/evaluate` and the connector-facing routes that
  record approvals and delegations answer only on a node started with `-lab-mode`.
- **Internal site certificates** apply only to destinations behind the organization's
  connectors.
- **Identity providers** are registered with https URLs only.
- **Erasing an organization** through the API names the deleted organization's incarnation.
- **Logs** on several Regions are read from every Region's records.
