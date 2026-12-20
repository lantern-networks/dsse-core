# Internal site certificates

When the DSSE Edge inspects a connection to one of your internal sites (a server behind a site's connectors), it
makes its own connection to that server and checks the server's certificate. Certificates from public CAs are
trusted already. A server whose certificate was issued by your own CA opens only after that CA is added here.
**Internal site certificates** lists the CAs your organization trusts for this.

## What the list shows

| Column | Meaning |
|---|---|
| Name | The name you gave the CA, or its certificate's subject when you gave none. |
| Issued to | The subject of the CA certificate. |
| Valid until | When the CA certificate expires. **Expired — not trusted** once it has: it stays in the list and is no longer trusted. |

**Reload** reads the list again.

## Add a CA

1. Under **Add an authority**, type a name you will recognise. It is optional.
2. Paste the certificate of the CA that issued your internal site's certificate: exactly one block from
   `-----BEGIN CERTIFICATE-----` to `-----END CERTIFICATE-----`. Do not include a private key or other
   certificates, and do not paste the site's own certificate. A certificate that is not a CA, or that has
   expired, is refused.
3. Select **Add**. **Authority saved.** appears and the list is read again.

Every DSSE Edge receives the change on its own, usually within half a minute.

If the certificate is refused, the reason is shown below the list and what you typed is kept.

## Remove a CA

Select **Remove** and confirm. Internal sites whose certificates the CA issued may stop opening on every DSSE Edge,
usually within half a minute. An entry cannot be edited: to rename one, add the CA again under the new name and
remove the old entry.

## What it covers

- Only your organization's connections, and only to servers behind your sites' connectors. A site on the
  internet whose certificate comes from a private CA is not trusted through this list: allow it in **Internet
  Access** without inspection, and the device then checks the certificate itself, as it would without DSSE.
- Only connections the DSSE Edge inspects. A connection that is not inspected is checked by the device, which
  must trust your CA itself.
- This is not the CA your devices trust for inspection. The two are separate.

## Notes

- Inside a tenant, its administrators use this screen; an operator uses it after entering the tenant.
- An administrator who can only read cannot add or remove a CA.

## More

- [Trusting certificates for internal sites](../pki.md#trusting-certificates-for-internal-sites): the same
  list in more detail, including what is recorded in the logs.
- [TLS and reachability](../idp.md#tls-and-reachability): an identity provider whose certificate comes from a
  private CA.
- [Upstream TLS compatibility](../upstream-tls.md): other reasons an inspected site may fail to open.
