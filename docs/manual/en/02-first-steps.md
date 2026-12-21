# 2. First steps

## Signing in

Open the address of your installation and enter your user name and password.

![Sign-in page](../images/en/login.png)

If your organisation uses single sign-on, there is an additional button. An
option that is greyed out is not configured completely; the reason is next to it.

After too many failed attempts (10 per account in 15 minutes by default),
further ones are refused, even with the right password. Wait a quarter of an hour.

## The menu

| Entry | What you find there |
| --- | --- |
| **Zones** | The zones you have access to |
| **Reverse DNS** | Names for IP addresses (PTR records) |
| **Approvals** | Changes that wait for a second person |
| **Audit log** | Who changed what, and when |
| **Administration** | Users, nameservers, certificates and so on; administrators only |

Your name at the top right opens your account. **You only see zones that have
been assigned to you or to one of your groups.** If one is missing, ask an
administrator for access.

## Your account

![Your account](../images/en/profile.png)

The page shows your groups and the zones you can reach. From here you set up a
second factor and manage [API tokens](14-api.md).

A password of a local account is changed by an administrator. With single
sign-on you change it at your provider.

## Setting up a second factor

With a second factor, a password alone is no longer enough to sign in. Any
authenticator app works, for example Aegis, 2FAS, Google Authenticator or a
password manager.

1. Open your account and choose **Set up an authenticator app**.
2. Scan the QR code with the app, or type in the secret below it.
3. Enter the six digits the app shows and choose **Activate**.

![Setting up the second factor](../images/en/2fa-setup.png)

From now on you are asked for a code after your password. Each code works once.
Where you are signed in already, you are asked for one as well.

**New device?** Click your name at the top right, then **Replace**. Besides the code
from the new app you need one from the old app.

An installation can require a second factor. You then get to this page right
after signing in and cannot go on without it.

**Lost your device?** An administrator can reset the second factor, see
[chapter 13](13-administration.md#resetting-a-second-factor).

> Programs that sign in with your password stop working when the account gets a
> second factor. Use an [API token](14-api.md#creating-a-token) instead.

## Language

The interface is available in English and German. It follows the language of your
browser. An administrator can set a fixed language in your account, which then
takes precedence.
