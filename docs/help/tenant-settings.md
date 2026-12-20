# Tenant settings

**Tenant settings** holds this tenant's name and the time zone the Console shows its times in.

## Change the settings

1. **Display name**: the name shown at the top of the Console and in the operator's list of tenants.
2. **Timezone**: choose a zone from the list, where each zone is named by a city and its offset from UTC, such as
   Tokyo (UTC+9). Under it, the current time is shown in that zone and in UTC, so you can see how times will read
   before you save.
3. Select **Save**. Every screen of the Console then shows times in the new zone.

## What the time zone changes

Times are stored in UTC, and these times are shown in the time zone:

- the times the Console shows for this tenant, both to its administrators and to an operator who has entered it
  while the tenant lets the operator run it;
- the expiry time written in an administrator invitation;
- the time on the page a browser shows when a rule blocks a site.

The **From** and **To** days chosen on **Logs & Audit**, for a search or an export, are days in this time zone too.

## Notes

- Saving needs an administrator role. **Analyst** and **Auditor** can read the settings.
- On the operator's own console, **Tenant settings** is under **Your own organization** and holds the operator's
  own name and time zone. Inside another tenant the operator has entered, it holds that tenant's, and the operator
  can read or change it only while the tenant lets the operator run it.

## More

- [Audit logs and data handling](../audit-and-data.md#find-and-correlate-an-event): reading log times in the
  tenant's time zone.
- [Organizations](../organizations.md): the time zone and the other choices made when a tenant is created.
