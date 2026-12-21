# 8. Approvals and audit log

## Four-eyes approval

For important zones it can be required that a second person checks every change.
Switch it on in the zone's settings with **Four-eyes approval**. It then applies
to every route: interface, API and import.

### Submitting a change

Work as usual. Instead of taking effect, the change becomes a change request. It
is listed under **Approvals**. Withdraw your own request there if it is no longer
needed.

### Checking a change

You need the level *Approve* or *Manage zone*, and the change must not be your
own. That also applies to administrators.

![List of approvals](../images/en/approvals.png)

1. Open **Approvals** and choose **Review**.
2. Compare **Before** and **After**. They show the complete records of the name.
3. Add a comment if you like, then choose **Approve and apply** or **Reject**.

![A change request](../images/en/approval.png)

If the same records have changed since the request was made, it cannot be approved.
Reject it; the change has to be submitted again. That way no newer change is
undone by accident.

The number of waiting changes is shown above the zone list. Approvers can also be told
by email, Matrix, Teams or a webhook, and requesters of the decision; an administrator sets that up
under [Notifications](13-administration.md#notifications).

> **Automation needs attention.** Programs that expect a change at once do not work
> in zones with approval. For certificates with acme.sh or certbot there is an
> [exception](12-acme-clients.md#3-zones-with-four-eyes-approval) in the zone's
> settings.

## Audit log

![Audit log](../images/en/audit.png)

The audit log shows who changed what and when, and by which route: interface, API
or background task. Filter by zone and by action. It also contains sign-ins and
failed attempts.

Administrators see everything. Everybody else sees their own actions and those in
zones they have access to. The technical reason of a failure is shown to administrators
only, because it can name internal servers. Entries cannot be changed or deleted.

Entries keep the language of the person who caused them.
