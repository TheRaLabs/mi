# Let your agent use a service you sign in to, without giving it your account

For APIs that give you no key to copy: Google Calendar, Gmail, Microsoft Graph, Jira and others. You sign in
once in your browser and say what mi may do. mi keeps what it gets in your OS keychain, asks the service for
a short-lived token when your agent needs one, and the agent sees neither.

Google Calendar, only to read it, is the example here. Google's part is from
[its own](https://developers.google.com/workspace/calendar/api/quickstart/python)
[docs](https://developers.google.com/identity/protocols/oauth2/native-app), read on 30 December 2026. **Nobody has
run this guide with a real Google account yet**, nor with Microsoft or Atlassian. mi's side was run against a local server
that plays such a service, and one made-up request to each of the three showed that they read the form mi
sends. If a step differs for you, [tell us](https://github.com/TheRaLabs/mi/issues).

> **Google's terms don't let every agent do this.** Its [terms for AI tools](https://workspace.google.com/terms/ai-tools), last changed
> on 21 December 2026, say that a tool driven by an AI agent must reach Gmail, Calendar, Drive and the rest through
> [Google's own MCP servers](https://developers.google.com/workspace/guides/configure-mcp-servers). The steps below call the Calendar API directly. The terms
> name one exception: internal use, which the admin of a Google Workspace
> [turns on](https://developers.google.com/workspace/guides/quota-dashboard#turn-on-internal). So follow them for Google only if that covers you. For Microsoft,
> Atlassian and [other services](#other-services) the steps are the same, and that rule isn't theirs. Read their terms too.
>
> **mi can use Google's own servers for your agent,** with a sign-in like this one:
> [Google Calendar and Gmail](mcp-servers.md#google-calendar-and-gmail).

You need [mi](https://github.com/TheRaLabs/mi#quickstart) connected to your agent, on a computer with a keychain and a terminal.

## 1. Make an app of your own at Google

mi has none: one shared by everybody would be a secret in a public repository. In the
[Google Cloud console](https://console.cloud.google.com/):

1. Make a project, and turn on the **Google Calendar API** for it.
2. Under **Google Auth platform**, choose **Get started**. As the audience, take **Internal** if your account belongs to an
   organization with Google Workspace, and **External** otherwise.
3. For External, go to **Audience** and add your own address under **Test users**.
4. Go to **Clients**, **Create client**, with the type **Desktop app**. Keep the page open: it shows a client ID and a
   client secret.

**While an External app is in "Testing", Google ends each sign-in after 7 days,** and you have to do step 3 below again. To
end that, choose **Publish app** under **Audience**. Google then warns you when you sign in that it hasn't checked this
app, which is your own.

## 2. Store the app's secret

```bash
mi secrets add calendar_client --keychain keychain://mi/calendar_client --store
```

It asks you for the value: paste the client secret there, and not into a chat. Google itself says that the secret of
a desktop app isn't really one, but wants it with each request. Without a `--url`, mi sends it nowhere else.

## 3. Sign in

With your own client ID:

```bash
mi secrets login calendar --provider google \
  --client-id 1234-abc.apps.googleusercontent.com --client-secret calendar_client \
  --scope https://www.googleapis.com/auth/calendar.readonly \
  --url "GET https://www.googleapis.com/calendar/" \
  --description "my Google Calendar, read only"
```

mi prints an address and opens it in your browser. Choose your account and agree. The browser then says that mi has
the answer, and the terminal that you are signed in.

- **Two limits, not one.** `--scope` is what Google lets mi do. `--url` is where mi sends the token, and `GET` that
  it only reads there.
- **`--client-secret` takes the name** from step 2, never the secret itself.
- **The browser is on another machine,** since mi runs on a server? mi prints an `ssh -L` command. Run that on
  the machine with the browser first, then open the address there. The server needs a keychain that works.
- **`--no-browser`** only prints the address.

## 4. Check it, and ask

```bash
mi secrets test calendar --url https://www.googleapis.com/calendar/v3/users/me/calendarList
```

It should say that `www.googleapis.com` accepts the key. Then ask your agent, for example: "Using mi, what is in my
calendar tomorrow?"

## When it stops working

Your agent gets `needs_user`, and is told that you have to sign in again. That is one short command, since the config has
the rest:

```bash
mi secrets login calendar
```

Google ends a sign-in after 7 days for an app in testing, after six months without use, when you take the access away,
and for Gmail when you change your password.

**To end it yourself:** `mi secrets remove calendar --delete-value`, and then take the access away at
[Google](https://myaccount.google.com/linkedapps). mi can't do the second.

**For a mailbox** at Outlook.com or Microsoft 365, give `--mail` in place of `--url`: then no API gets the token, only the mail
server. See [Gmail and Outlook](read-mail.md#gmail-and-outlook).

## Other services

| | Microsoft Graph | Jira and Confluence |
|---|---|---|
| In the command | `--provider microsoft`, and `--tenant ID` for an app of one organization | `--provider atlassian` |
| Your own app | [Entra admin center](https://learn.microsoft.com/en-us/entra/identity-platform/v2-oauth2-auth-code-flow), App registrations, platform **Mobile and desktop applications** | [Developer console](https://developer.atlassian.com/cloud/jira/platform/oauth-2-3lo-apps/), an OAuth 2.0 integration |
| The address to give it | `http://localhost/callback` | `http://127.0.0.1:8767/callback` |
| A client secret | none | yes: step 2, with that name |
| A scope that only reads | `Calendars.Read` | `read:jira-work` |
| `--url` | `"GET https://graph.microsoft.com/v1.0/"` | `"GET https://api.atlassian.com/"` |

mi adds the scope `offline_access` for both, since they give no lasting sign-in without it. Atlassian's docs don't say whether
it takes an address with `127.0.0.1`.

**Any other service** that follows OAuth 2.0: give `--auth-url` and `--token-url` from its docs in place of `--provider`. If it
wants the exact address the browser comes back to, choose a port with `--redirect-port 8767` and give it
`http://127.0.0.1:8767/callback`. What else its address needs goes in the query of `--auth-url`, such as
`https://example.com/authorize?audience=api`.

## What to know

- **Many services give a new refresh token each time and end the old one.** mi puts the new one in the keychain before it
  uses the token. All your agents' sessions share one, and take turns.
- **If the new one gets lost on the way, you have to sign in again.** That is so when the keychain doesn't take it (mi tries for
  two seconds), when the connection breaks before the answer is here, and when mi is killed by force or the machine loses
  power in between. It takes a fraction of a second about once an hour, so it should be rare. Closing a session is no such
  case: mi finishes first.
- **A refresh token of over 1,900 characters** doesn't fit in the keychain the way mi writes it. mi says so, and warns you at the
  sign-in from 1,500. If the service gives you one that is too long later on, sign in again.
- **The keychain is the only place** for a sign-in at such a service. With one that gives no new refresh token, as Google,
  `ref` in the config can name another store, but `mi secrets login` fills the keychain only.
- **What mi may do is up to the scope you agreed to.** Take the narrowest one.
