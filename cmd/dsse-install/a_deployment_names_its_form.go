package main

// deploymentFormKey names, in a machine's deployment.env, the form its deployment keeps its data in.
//
// Release 0.5.0 keeps the asset catalog, the policy rules and the ledger of enrolled devices as one row for each
// record, and an Edge records each enrolment beside its ledger file. A deployment that an earlier release
// installed keeps them in another form, and this installer has no step that carries that form over. The key is
// written once, where a deployment is made (from -host, -up or a plan's minting), and every carry — with a plan or
// without — and -upgrade keep it as it is; nothing else writes it. Its absence therefore means the machine was
// installed by a release before 0.5.0, and -upgrade refuses such a machine before it changes anything.
//
// Only the form this installer knows is moved. A value it does not know — a later release's, or one written by
// hand — is refused before anything is changed, in the same way as a missing one. A later release that changes
// the form gives the key a new value, and its installer says which earlier values it carries over.
const deploymentFormKey = "DSSE_DEPLOYMENT_FORM"

// thisInstallersDeploymentForm is the form this installer's release keeps a deployment in.
const thisInstallersDeploymentForm = "1"
