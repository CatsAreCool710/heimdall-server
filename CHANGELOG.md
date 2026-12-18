# Changelog

What changed in each release of the Hermod server. Each version starts with Breaking changes, what stops working with apps or servers of the version before, and Upgrading, what to do when moving to it, when it has any. Its changes are then grouped as Added, Changed, Removed, Fixed and Security, in the style of [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), one line each; the [documentation](docs/index.md) has the details. The first release has no version before it, so its entry describes what the server does, grouped by subject. Dev builds also list their own commits. Versions follow [Semantic Versioning](https://semver.org).

## [0.1.0] Unreleased

- Keep pending contact checks quiet and identify a refusal to talk by its room and request, including across servers.
- End the wait for a turn promptly when the federation link refuses it before it reaches the room.

- Verify that a newcomer starts its own idle record when joining an existing group.

- Check that a member with even one second missing from the signed idle period cannot carry the removal on replay.

- Check that a member who received both a kick and a ban still carries out the kick after the ban is lifted.

- Wait for database shutdown when a federation command finishes, including a refused command. Give the command tests a deadline.

- Keep an empty poll for restart requests from producing a false access warning.

- Check the account commit limit across device reauthentication, including slow runs that outlast a binding.

- Check delivery against devices that retain sealed joining evidence through an offline removal. The host keeps the same replay window.

- Answer a bound device when its submission never arrived so it can retry the exact change after a reconnect.

- Check ordinary private invitations against the signing member’s occupied device and current permissions, including when no guest pass is involved.

- Verify that rotation and succession clear a cancelled starter's tentative keys before the next review can take effect.

- Restrict sealed restart invitation checks to continuing members present at ticket acceptance, for the exact pending review or accepted start.

- Stage a remote member's private restart on the authenticated connection before the destination exists. Unknown and local-only rooms keep the same response.

- Verify the granting device's exact signed head on private restart delivery and each encrypted replay request.

- Require a verified account place or ownership to start encryption. Visitors to public channels still self-join once the group exists.

- Return the exact result of a concurrent group start to the device that needs to discard its tentative group and join the accepted one.

- Deliver signed ownership offers and lapses to connected first-party devices. Keep the same pending decision available at the next login.

- Check that a reconnecting member sends a queued departure to the original host and accepts only its matching receipt.

- Verify recovery across two servers from a prior member's own saved group when only their replacement device can authenticate.

- Check a remote member's old room credential with its home before adopting a group. Never transfer an earlier admission to a new account with the same name and key.

- Let an entitled prior member replay missed MLS changes across a restart. Seal the changes before retiring the group and count both groups against the same replay limits.

- Check a missed successor admission through ordinary MLS replay over a fresh federation link. Use the original room for invitation signatures across key changes.

- Check the recipient's occupied MLS device for succession and handover. Notify the Owner when the last such device leaves and the offer lapses.

- Check a private successor's continuing place at closure and the actual accepted grant on replay. Keep the outcome of a competing withdrawal across restart.

- Preserve both account signatures when a successor links a replacement identity on the first roster. Check an earlier designation against the signed continuation of the same term.

- Verify both signatures on private succession and seal each executed roster link for a continuing device. Keep designation and invitation records out of restart replies.

- Verify the channel Owner and complete restart decision on the follower before forwarding evidence to the requesting device.

- Let a continuing device verify a private restart through its previous room binding. Keep the prior signed rules, roster chain and approval only for the replay window.

- Explain when a requested rotation conflicts with a pending revocation or the key is no longer available.

- Bound stack use for every caller of the group dispatcher when declining a nomination republishes the room state.

- Require a new Owner review if another rotation changes the key for a pending private restart. Keep valid signed Removes for the original group.

- Keep a retiring Remove key for groups that still name it. Migration 0053 tracks final retirement and emergency revocation. A replacement device can start a fresh group through routine rotation using the usual signed evidence.

- Reject delayed directory answers after acknowledging a newer remote list, identity retirement or account closure, even on the first login. Migration 0052 ties the check to the receipt.

- Finish relaying the last voice frame before its count can release the floor across servers. A delayed completion cannot count toward the next turn.

- Send only reviewed private evidence to its host. Retry the same signed delivery until receipt and stop queued evidence on withdrawal. Migration 0051 keeps the cancellation across deletion.

- Sign for private reports after durable storage. Check the reference at the host before enabling channel action. Migration 0050 remembers withdrawals even when they arrive first.

- Issue a private report reference to an admitted device under its own signed request. Migration 0049 scopes references to the verified channel, generation, home and place.

- Stop sending and discard the recording as soon as a voice permit is revoked. If a rule makes the talker a Listener, give that reason even when an audio packet or timer observes revocation first.

- Deliver member changes and contact endings to remote homes in order, including while the recipient is offline. Migration 0048 ties retries to the original notice and deadline.

- Accept a queued signed departure from a reconnected remote device only for its exact occupied place. Keep group processing off the nested link and room dispatchers' stack.

- Use the proved room kind on both sides of a remote open. Drop ticket material in either direction for a public channel, even if the host omits its channel record.

- Check private invitations against the remote member's signed list and lifetime on binding. Count verified remote members in the leave view while keeping every ownership offer local.

- Deliver account changes to the relevant hosts through a durable, signed queue. Migration 0047 replaces device-list dues. Delisting checks now reach occupied devices in disconnected conversations.

- Keep checks of remote logins out of the shared directory cache. Reject a signed device list older than one already seen.

- Record the host at a remote recipient's home before forwarding signed contact acceptance. Migration 0046 keeps that route through device absence. Closing or replacing the identity queues a signed delivery in the same transaction.

- Route signed group requests to the selected host. Bind remote sessions to the login device and the account's signed directory. Migration 0045 records verified remote lists and limits daily remote starts.

- Use the signed group transport for all MLS changes. Migration 0044 drops the unsigned commit journal. The sealed head of a group awaiting adoption stays frozen.

- Exercise private key changes, public renames and offline retirement with admitted devices. A changed device list requires a fresh proof before a move.

- Keep a joiner's encrypted history bundle available when the outgoing queue closes. Check delivery separately for each device on the account.

- Check listen-only tickets, speaking rights, staff rank and bans in signed groups. An Owner using a second device keeps the first on the signed list.

- Exercise posts, voice quality, turn limits, presence and shutdown from verified MLS devices. Two devices on the same account share the speech limit.

- Test channel starts with signed commits and the real tree transport. Reject attempts to start a public or private channel as a closable contact conversation.

- Verify moves from signed groups. An Admin needs a verified place in the private channel to start the group, even when their account appears on the staff list.

- Use the signed admissions in hosted groups to identify delisted devices, including offline ones. Opening a room alone gives it no device list.

- Exercise the per-account commit limit with signed renewals and check that saved receipts remain available after the limit is reached.

- Verify the welcome message with two member devices and a real renewal. Refuse copies from accounts that opened the room but have no device in the group.

- Tell the sender when the group advanced before its move arrived. Verify sealed redirects, late signed changes and replay expiry on the same connection.

- Test a labeled private invitation through a signed self-join and replay. The joining note stays sealed and the next renewal carries no invitation.

- Exercise signed group creation over the socket with a missing tree, corrupt parts, conflicting attempts and a verified snapshot.

- Require a signed first roster and a current server Admin or Owner to reserve a public channel name. A configuration change cannot move a channel to another domain.

- Exercise signed contact confirmation and actual group changes in relay tests for messages, receipts, history, push and closure.

- Prune old commits and their results as soon as a new change exceeds the replay window. Refuse expired receipts before the next cleanup.

- Verify the moving device and pending removals before a key change. Retire the public tree on a move and limit replay to the final devices.

- End a voice turn when a join advances the group. Remove the queue that kept a join waiting for the speaker to release.

- Require a signed existing membership claim and room access before stopping retirement. Check the deadline under the database lock whichever arrives first.

- Deliver the first commit after device confirmation even when it arrives before the next background check.

- Count signed group changes against the account's existing limit. A saved result remains available after a lost reply.

- Ask idle devices to prove their place again on room changes. Stop relaying an unrenewed voice turn when its device proof expires.

- Keep independent room sessions for each connection. Opening a second room no longer drops the first room's eligibility for nominations and history.

- Recheck the exact member view before last-member deletion. Keep ordinary leave and unconditional Owner deletion separate.

- Keep identity changes within the frame limit. Check paged reviews and individual signed approvals together before taking effect.

- Finish refresh requests only on a verified renewal. Store the last history part and complete that handoff atomically. Remove the ability to clear unrelated requests by listing their numbers in a commit.

- Require a reviewed identity change. Retire old admissions and contacts, preserve a linked Owner only with an exact signed continuation, and settle old holdings on confirmed loss of the secret.

- Keep a key revocation announcement pending until the server publishes the updated discovery document.

- Require both contact signatures before sending. Confirm once and recover the same receipt after a disconnect. Closing either account ends a confirmed local conversation even before the second device joins.

- Keep final account standing out of name lookups. Retire closure requests to carriers. A name, suspension or disable cannot authorize removals.

- Apply signed bans to the verified tree at adoption. For an adopted device with no known entry date, require a verified observation at or before a kick.

- Remove the old ban and kick requests to carriers. At first startup close an old channel with a pending kick that lacks its staff and admission history.

- Accept departures only for signed, occupied admissions, even after the account leaves. Retire former-member tracking and bare guest and idle requests.

- Close an old, unadopted channel once if a pending departure names only a leaf. Discard old idle scans and start observation at adoption.

- End guest passes without asking a carrier to remove anyone on a bare acceptance. Only an occupied admission can receive a Remove.

- Close a frozen pre-upgrade private group once if an outstanding guest restriction or pending expiry has no verifiable device admission. Keep completed removals and ordinary memberships.

- Preserve the signed guest admission across an outage and check it again before removal. A new pass or missing proof blocks the old removal. Keep a guest as a member in one write.

- Bind restart recovery to the previous group and current membership. Relay sealed evidence and room access grants only to their intended devices.

- Require the private Owner's signature for a new group when every device is due to leave. Cancel pending starts on succession and save one winning receipt with the new group.

- Verify every occupied place and removal before serving a frozen view to an eligible restart device.

- End a suspended Owner's private channels at account closure, even with a successor. Check the signed suspension again at closure.
- Reject signed channel rules for the wrong kind before they can affect an accepted succession.

This is the first release of the Hermod server.

Data from development builds is not supported.

Start with an empty database and a configuration file that `hermod-server config init` writes.

### Accounts and logging in

- Let one public Owner leave the others in place. Require an exact signed decision from the sole Owner's bound device to end a channel.

- Recheck every holding on self-deletion. Share the checklist across fresh logins and recover a lost receipt for 30 days without retaining the account.

- Review permanent account closure separately in the app protocol or on the web. A confirmation works for just that account and staff login.

- Require `user delete NAME --confirm` for final closure. Keep public co-owners, transfer to a verified successor or end the channel for everyone in the same transaction as account erasure.

- Refresh the room when staff change access or an ownership offer changes. A join lock admits a replacement phone only for a verified continuing account.

- Sign and order independent account restrictions together with their channel holds. Disabling an account no longer sends requests to remove its devices.

- Sign final account closure for the exact account lifetime. Pause every affected hosted group and commit the removal work with the deletion, including for contact groups.

- Derive public channel rooms separately from private rooms. Check the authentication key on private creation. Names can no longer displace a private channel.
- At first startup close old public rooms and proven private occupations of former public rooms. Preserve ordinary private rooms and their listings.

- Sign an idle observation for each unrenewed admission. Check the last renewal again before accepting a removal.

- Retain a sealed proof for each self-join while its place is occupied. Check signed reports of a failed admission against that proof.

- Ask one confirmed device to carry a removal. Another eligible sender can act at once, including after a refusal.

- Check signed bans and kicks against the channel's staff at the time. Lifting a ban preserves any separate reason a device must leave.

- Check holds before granting a turn, forwarding voice and text or keeping a recording. End a turn if a new removal makes its keys unsafe.
- Deliver sealed history to the device that joined. Removing that device cancels outstanding requests and drops any waiting parts.

- Show and rotate the server's Remove key by generation. Finish existing signed removals on ordinary rotation. Revoke and reissue them after an emergency replacement.

- An authorized member can replace a damaged sealed joining key for the same head. A repair never replaces the tree or advances the epoch.

- Check every local group admission when a signed device list changes. Keep proof when a later list restores the device.

- A signed departure affects just the named admission. Hold the group until a remaining device commits the host's verified Remove.

- Bind tree, sealed joining key and admission pages to a single group revision. Return the original change and its backing for offline replay.

- Verify member renewals, proposer settings and self-joins against the stored public group. Keep the sealed self-join copy for replay.

- Verify a group's initial tree and advancing member commit together. Persist only the resulting public group, sealed successor and replay evidence with the exact device receipt.

- Bind local room changes to the registered login device and recheck the current account identity before a write.

- Close an old channel at first startup when a pending account deletion cannot be matched to an account lifetime. Notify members and retain the retirement answer for offline copies.

- Keep each occupied leaf of an adopted group, including older leaves with the same certified device and different membership keys.

- Stage bounded group uploads for an authenticated device. Reject mixed attempts and discard conflicts without publishing partial data.

- Publish a separate Remove proposer key in the server key log and prove it against a device's fresh challenge.

- Include each signing key's generation and first valid time in discovery, even when federation is off.

- A channel closure survives a restart before the next delivery to a following server. A delayed delivery cannot unsubscribe a new channel at the same address.
- A restart clears incomplete uploads. Attempt records expire after 30 days.

- Suspending or disabling a channel Owner freezes the channel. Each
  Owner's restriction and any staff suspension lift independently.

- Public channels can add a local co-owner through a signed offer and
  acceptance without removing anyone else.

- Keep signed local ticket evidence through a move or an expired
  capacity count. A departure or identity change ends that place.

- Returning devices can check a channel's closure across servers even
  after notices expire or another device has acknowledged.

- Account notices survive a disconnect and channel deletion. The server sends them in order to the member's own apps until acknowledged. Final notices expire after 30 days.

- The server records a fixed 30-day adoption deadline for existing groups. A verified member open protects the room from timed retirement. Channel deletion retires the group in the same transaction.

- Send a signed account change to the hosting server before automatic logout can disconnect the last device in a federated conversation.
- On first startup, delete channels whose signed rosters have multiple private Owners, a foreign Owner or no local Owner. Queue closing notices and retire the rooms in the same transaction. Offline commands never perform this cleanup.
- Deliver the signed replacement roster with each handoff offer. Verify signed handoffs and succession against local membership. Notify the Owner when a successor leaves the channel or server.
- Require local channel Owners and a single private Owner. A disputed holding blocks only the affected account. Remote moderators keep their role.
- Ownership follows signed rosters. The server tracks each account and channel separately through name reuse and checks settlement before the operator can delete an account.

- Old staff exclusions now hold new admissions for channel review. The server discards the individual records without issuing a ban or removing a device.

- Moderators can hide public channels from discovery and lock new joins separately. A suspension can be lifted only by its own reference, and a name block requires a receipt for deleting a public channel.

- The list of an account's devices says each login's encryption device (`key_device`), so the apps can name a device that is new on the account's signed device list.
- Accounts with closed, by-approval or open sign-ups, server invites, OPAQUE password logins with optional two-step verification, login links, device codes, and a login link for another device asked for from an app.
- One logged-in connection per device for the account and its conversations, end-to-end encrypted: the server knows who is in which channel, so bans hold, but never what is said.
- The server needs apps of the same release. Until version 1.0, the protocol changes between releases while its version on the wire stays 1, so apps of another release may be refused, or work only in part.
- A new account gets no name that looks like the name of an account the server has: `Kirn` beside `Kim`, a Cyrillic letter for a Latin one. Sign-up says "That name looks too much like the name of an account that already exists. Choose another name.", without naming the account; `hermod-server user add` says "That name looks too much like Kim, which already exists."
- The names admin, administrator, owner, moderator, mod, support, staff, system, root, hermod and server are reserved for accounts and channels, in any letter case and in what looks like them: "The name Admin is reserved. Choose another name."
- Account names and channel names cannot start with `#`, `&` or `-`. A name with a full-width or small `@`, `#` or `&` is refused where the sign itself is, so no account can be named to look like someone on another server.
- Where sign-up is closed, the server says that a name is taken only to someone with a good invitation, so nobody can ask which names exist.
- Changing the password does not log out the device that changed it.
- A Hermod app's login through the browser becomes one of the account's devices and is used up once logged in with, as a login link is, so a first device sets up its keys and stays logged in.
- Where a command, the apps or the web pages take an account, a whole address may have `@` in front, as in `@kim@example.net`. A channel's address where an account is asked for, and an account's where a channel is asked for, are refused with a message that says what to type.
- Contact links. A person shares a link that lets its holder send them a contact request whatever requests they take otherwise. The server keeps the hash of each link's ticket with the account, its label, when it ends and its uses, never the ticket, and counts one use for each sender, named by a whole address. A link that ended lets nobody through. An account has at most 100 open contact links.
- Blocking: an account can block a person or everyone on another server, and the server drops their contact requests and channel invites without telling them.
- Local accounts. An account can be local to this server: other servers get the answer for an account that does not exist when they look it up or leave it a note, and the account reaches no other server. It cannot add contacts on other servers, accept their invitations, join or ask to join channels they host, or open, create or ask to join a channel that other servers can reach, on this server either. It keeps its contacts on this server and its channels on this server only.
- The person makes the account local in their app. An Admin or Owner does it with `hermod-server user local NAME` or on the account's web page, and then the person cannot undo it; `user federated NAME` undoes it. `[federation] new_accounts = "local"` starts new accounts local; the default is `"federated"`. `user list` and the admin page show which accounts are local, and `audit list` records each change by the staff.
- A local account is put out of a conversation when someone of another server comes into it. An account that is made local while it waits for another server to open a conversation does not get in when the answer comes, and the other server is told that the device is gone. A device whose account is local is told so once when it logs in.
- A local account cannot be put on the staff of a channel that other servers can reach, when the channel is made, when its staff list changes, or when it is opened to other servers, because the staff list goes to those servers and would name the account. The person who asks is told: "The account of NAME is local to DOMAIN, so it cannot be on the staff of a channel that other servers can reach."

### Channels

- Leaving a channel releases a membership place. Only deletion releases the channel's place in its creator's count.
- A channel is on its own server only (`&General`) or open to other servers (`#General@example.org`), and a channel starts on its own server only. Other servers are told nothing of a channel on one server only: a lookup, the public list and a request to join answer as for a name that no channel has, and an account of another server cannot open it.
- An app says which kind it creates and looks for (`federated` in `channel_create` and `private_channel_create`, `reach` in `channel_find`). An Owner opens a channel to other servers with `open` in `move_channel` (Channel settings in the desktop app, `channel open` in the terminal apps), which moves it to a new room at `#Name@example.org`, with your server's domain.
- A channel's address is written `#Name@domain`, as in `#General@example.org`. `channel list`, `channel list --rooms`, reports and the record of what the staff did show public channels that way, and `&Name` for a channel on this server only. An app that asks for a channel on another server as `General@example.net`, without the `#`, is refused with "A channel's address starts with #. If you mean the channel, type #General@example.net."
- The `channel` commands take the bare name, `'#Name'` and `'#Name@domain'`. Put the last two in quotes, because most shells read `#` as the start of a comment.
- `channel list` and `channel list --rooms` show which channels are on this server only and which are open to other servers. `channel servers` and `channel allow-server` say so when a channel is on this server only: "General is on this server only: it takes nobody from another server. One of its Owners opens it to other servers from an app."
- Only server Admins and Owners create public channels. A channel keeps its kind when it moves, including across federation. A public room never returns a private ticket on open.
- A confirmed public self-join proves a continuing account place for ownership offers. A membership count or an unconfirmed device grants no such right.
- `[channels] public` controls private directory listings. `private` controls private creation. Both accept `everyone`, `staff`, `admins` and `nobody`. The public creation quota is gone.
- A pool of invite-only channels for each account: `[channels] private_per_account`, 25 to start with and 0 for no limit, is the most invite-only channels one account may have created and have. Public channels are counted apart, staff are not limited, and deleting a channel frees its slot. An account that has more than the limit keeps them and creates no more until it has fewer. Owners can change the number from the apps. Admins give one account its own number with `hermod-server user channels NAME N`, or `user channels NAME default` for the server's number again, and with **Invite-only channels NAME can have** on the account's web page. Apps can ask the server how many channels of each kind an account has and may have.
- Large public channels take new people: the server keeps each channel's encryption tree apart from the rest, up to 4 MiB (about 7,300 member devices), and takes and hands it out in parts. A change to who is in a channel whose tree has grown past that is still taken, so people can still be taken out, and no one new joins until the tree fits again.
- Text messages are kept as history items: the server passes a message's MLS message to the people online and keeps the history item that comes with it, with its epoch, which devices open with the keys of that epoch long after the group has moved on. A server that follows a room keeps the item too. A live message names the item kept for it by its hash, by which a channel's staff delete it on another server.
- History for newcomers: a device that joins sends a key it made for the hand-off (`history_key`), and the server asks one connection in the room at a time, never the joiner's, to hand it history (a `history` due), another after 30 seconds. The first whole bundle (`history_bundle`) goes to the joiner's account in the room, now or when it opens the room, and is dropped once given or after a week. A device is handed history once, and once more, by another connection, after keys that opened nothing (`history_bundle_bad`). A device on another server sends its key and gets its bundle through its own server.
- Voice messages are not cut by people joining: while someone talks, the server holds a new device's join, and asks nobody to make a change to the group, until the voice message ends or reaches the talk time limit. Then the joins go through in the order they came.
- Separate member limits: `[channels] private_members`, 100 to start with, for invite-only channels, and `[channels] public_members`, 1,000 to start with, for public ones; 0 is no limit. Owners can change both from the apps. Accounts of other servers count as members of a channel this server hosts. A channel that has more members than its limit keeps them, and takes no more until it has fewer or you raise its number.
- Admins can set member limits on hosted public channels from the web page.
- A channel that is full tells the app how many members it has, so the app can say "General is full: it has 100 members, the most this server allows."
- Leaving a channel or a ban signed by its staff frees a place.
- The server keeps which accounts opened an invite-only channel for 365 days, so a member who was away opens it again without another invite link.
- A public channel name, or a name for the public list, that looks like one the server has is refused: "That name looks too much like Help, which already exists." Names are compared by their skeletons (Unicode Technical Standard #39, the `unicode-security` crate), so a Cyrillic or Greek letter in place of a Latin one, a capital I or a digit one for a small l, and another letter case all count.
- A public list of channels. Every account can ask for it: the server's public channels, and the invite-only channels their Owners put on it with a name and a description of at most 200 characters. A listed channel stays invite-only and end-to-end encrypted; listing it shows the server and everyone who sees the list its name and description. Who can list a channel follows `[channels] public`. One answer holds at most 500 channels, and the server reads the list a page of 200 at a time.
- Private aliases stay in the ordinary directory and outside both staff lists.
- Asking to join a listed invite-only channel. The server keeps each request, the asker's address and the time, and shows it to the channel's Admins and Owners. One request waits per account and channel, at most 100 per channel, for 30 days. Asking is held to the limits on contact requests. A channel's Admins can turn requests off in its rules (`no_join_requests`).
- A request to join carries a token that the asker's app made. The server keeps the newest one with the request, shows it to the channel's Admins and Owners, and tells them again when another of the asker's devices asks with another one. `POST /s2s/1/ask` carries it between servers.
- A room that a channel moved away from says "The channel moved. Open it again." only to those who have it open.

### Invite links to invite-only channels

- An invite-only channel takes a new member only with a join ticket as well as its key. A new member needs an invite link that the server knows: the app tells the server only a hash of the link's ticket, with an expiry, a number of uses and a label. The server checks the ticket when someone joins and counts one use. Members and the channel's staff open the channel without one. Between servers, the server that hosts the channel checks the ticket.
- Signed invite links. The device that makes an invite link signs it, and every account that joins with one signs for it. The server refuses a link with no signature. It lets nobody join with a link unless the account has published keys and signed for the link.
- The server keeps each invite link as its maker's device signed it, and what each account signed to join with one. It hands the signed link to the account that joined, and what the account signed for it, at every open (`opened` has `accept`), and sends what the account signed with that account's changes to the encrypted group. The members' apps check both.
- The members' apps take out of an invite-only channel's encrypted group every account that comes into it with no invite link to show, or with one that does not check out, unless the account already has a device there or is on the channel's staff. They check a link against its maker's key in the group or on the signed staff list, so a server that passes requests on cannot make an invite link in a member's name.
- A member of a channel's staff signs every term of an invite link, and the server takes a link from the staff only as it was signed and only if a key on the signed staff list signed it. A server that passes the request on cannot take the guest pass, the listen-only, the number of uses or the end off the link, or make a link in a staff member's name.
- An invite link lets one account in once. An account that left an invite-only channel, or was kicked from it, is refused with the link it joined with before, and the person's app says "This invite link has been used up."
- An invite link ends with its maker's place in the channel: the server revokes the links of an account that leaves, that is kicked from an invite-only channel, that the channel's rules ban, or that the server's staff block from the channel.
- A channel's rules can keep the making of invite links to the channel's staff (`no_member_invites`). The server refuses a member's link then.
- An account makes at most 20 invite links and contact links at once, and 60 an hour after that: "You are making links too fast. Wait a few minutes." The server keeps the newest 200 ended links of a channel or an account and forgets the rest at once.
- Only channel staff manage invite links.
- Joining with an invite link writes the membership, the end of a guest pass and listen-only in one step, so a server that stops in between leaves no guest without an end and no Listener as a full member.

### Guests and Listeners

- Guest passes. A join ticket to an invite-only channel can make whoever joins with it a member for a time, at most 30 days. A pass lets each account in once, so a guest whose time ended needs another one, and a guest makes no invite links. The server tells the channel's members who is a guest until when, puts a guest out when the pass ends, and asks one member's app to take the guest out of the encrypted group, which gives it fresh keys. An Admin or Owner can make a guest a member whose time does not end.
- A guest's app signs for its pass, the server takes a guest only with that signature and hands it to the members, and their apps take a guest out only on it. A server that hosts a channel therefore cannot put a member out of the channel's encrypted group by saying that a guest pass ended.
- Guest passes end by the server's clock only while the clock can be trusted, as everything else that is deleted by time: not for a day after it jumps. That holds when the server looks for passes that are over, and when someone opens the channel.
- Listeners. A channel's signed rules can list Listeners: members who hear and read, and are refused the floor, messages and nudges. A join ticket can be listen-only, and whoever joins with it is a Listener until the rules list them or an Admin or Owner of the channel clears it. Nobody on a channel's staff is a Listener. An invite link that a Listener makes is listen-only.
- A channel's rules list its Listeners as marks of their addresses, 22 characters each, and a channel has at most 1,000 Listeners. The server refuses rules with more or in another form: "A channel's rules list at most 1,000 Listeners, each as a mark of 22 characters."
- The members' apps take nothing new from an account that the channel's signed rules list as a Listener, live or stored, whatever time the Listener's device wrote into it. A server cannot silence a member by naming them a Listener: only the signed rules, or the member's own signature for a listen-only link, do that.
- Someone who joined with a listen-only link is held to listening by the members' apps as well as by the hosting server, on what the account signed when it joined, until the channel's signed rules say that an Admin or Owner cleared it. After the channel changes its key, the app of the Admin or Owner who changes it writes them into the new room's signed rules, so they stay Listeners.
- A member who is made a Listener while talking loses the floor at once and is told "you are a Listener in this channel now".

### Voice

- Push-to-talk voice, sealed so that only members hear it. The server that hosts a conversation gives the floor and passes each talker's sound on.
- A talk time limit for the whole server, from 15 seconds to 10 minutes, which channels can make shorter.
- There are seven voice qualities, each a constant bitrate so that packet sizes say nothing of what is said: `minimal` (Codec2 at 1,200 bit/s, 240 ms packets, about 6 kbit/s with everything a packet carries), `ultra-low` (Codec2 at 1,600 bit/s, 120 ms packets, about 10 kbit/s), `very-low` (Opus 8 kbit/s, 60 ms, about 30 kbit/s), `low` (Opus 12 kbit/s, 60 ms, about 38 kbit/s), `medium` (Opus 16 kbit/s, 40 ms, about 53 kbit/s), `standard` (Opus 24 kbit/s; about 110 kbit/s in 10 ms packets, 67 in 20 ms, 45 in 40 ms) and `high` (Opus 48 kbit/s; about 134 kbit/s in 10 ms packets, 91 in 20 ms).
- Below standard, each packet carries the whole packet before it too, so one lost packet is heard exactly as sent. At standard and high, Opus's own smaller copy (in-band FEC) does that.
- Voice packets at standard quality are 10, 20 or 40 ms long, and at high quality 10 or 20 ms.
- The highest voice quality. An Owner sets the highest voice quality anyone talks at in the conversations the server hosts, with `quality` under `[talk]` in the config file or `server set voice-quality` in the apps: one of the seven, `"high"` to start with.
- The shortest voice packets. An Owner sets the shortest voice packets anyone sends in the conversations the server hosts, with `packet_ms` under `[talk]` or `server set voice-packets` in the apps: 10, 20 or 40, 10 to start with.
- The server tells every device in a conversation the talk time limit, the highest quality and the shortest packets when the conversation is opened, and at once when an Owner changes one of them.
- Each talk says its voice quality, and the server refuses a talk above the highest quality that it or the channel's rules allow, whatever its packet length: with `medium` the highest, `standard` is refused in 10, 20 and 40 ms packets alike.
- The server cannot hear sealed sound, so it also counts it, as a backstop. Each talk may send the most sound that its own quality or any below it sends in a second and a quarter as much again (in bytes a second: 375, 500, 2,500, 3,750, 5,000, 5,000 and 7,500 from minimal to high), after two seconds' worth at once, and as many packets as the shortest allowed make in a second and half as many again. The count is per account, kept from one talk to the next and across its devices. The server drops what is past that.
- The server turns off Nagle's algorithm on the connections it accepts (`TCP_NODELAY`), so a message is sent as it is written: asking for the floor and being given it, and sound where it goes over the WebSocket.
- A `debug` line that can be turned on alone, `hermod_server::voice_timing`, says how long the server held each talk's sound between reading it and handing it on, how many packets it passed and dropped, and the longest wait between two. It names no account and no conversation.

### Text and history

- Messages, nudges, replies, reactions and stored history, sealed so only members can read them, with how much is kept set by the server and each channel, and by each account for itself with **Keep my history for**. A voice message as long as the longest talk time limit, at the highest quality, is kept whole, about 6 MiB, and a device downloads it in parts.
- Read marks: each account's encrypted record of how far it has read and heard each conversation, which its devices share so that what is heard on one is not missed on another. The server keeps one per account, at most 64 KiB, apart from the account's lists, takes at most 60 saves a minute from an account, and tells the account's other connections when it changes. A new migration, 0003, adds its table.
- Read receipts in contact conversations, for accounts that turn them on: passed to the room's other connections, with the newest of each account in each room kept for later (`seen`, `seen_get`, a new table by migration 4). Encrypted for the two accounts, at most 1024 bytes, 60 a minute from an account; refused in channels.
- Read notes: what one of an account's devices read or heard a moment ago, passed at once to the account's other connections and kept nowhere, so they update before the next save. Each is 256 bytes and encrypted; the server takes at most 90 a minute from an account and drops the rest. It tells a connection when another of the account's devices comes or goes, so a device alone sends none.

### Channel staff

- Channel staff levels, Owner, Admin and Moderator: kicks and taking the floor only against someone below, the welcome message for Admins, and moving a channel or **Delete channel** for its Owner, which ends its conversation too.
- A channel's staff kick and ban only those with a lower role than their own. The server refuses a kick of someone with the same role as the one who asks or a higher one, and rules that newly ban such a person or keep them out by a list of servers. This holds for staff on other servers too. An Owner who wants another Owner out first changes the staff list.
- A kick from a public channel is for the moment: it frees no place, and the person kicked can come back. A Moderator can kick, while taking a place away for good is a ban, which only an Admin or Owner signs.
- A kick from an invite-only channel ends the membership. The server forgets that the account is a member, whether or not it is connected, and revokes the invite links it made. The account opens the channel again only with another invite link, from anyone who may invite. A ban is what keeps someone out. `kick` names an account and puts out every connection of it.
- A kick, making a guest a member and making a Listener a member are actions that one of the channel's staff signs for the channel, the account and the time, not for one connection, so every member's app can check them and a server can pass them on. The server takes one only within five minutes of when it was signed, and only with a key on the channel's newest staff list.
- Changes due to a conversation's encrypted group, such as taking out a kicked account's devices or a guest's whose pass ended, are kept until they are made, across restarts. The server asks one connected device at a time to make them, the one longest in the conversation that is not talking, and asks another after 30 seconds without the change or once the device says why it will not. When the change comes, the other devices are told who was taken out and why. New rules or a new staff list go to every device, which fetches them first.
- Where these changes come from: a guest's pass that ended, a kick, rules that ban more than before, a new signed device list of an account in the conversation (after a logout, an unlink, a password change or a change of keys), a device that left a channel for good, and an account the server's staff deleted or disabled. A device that was not connected when its account left a channel sends its leave later, and the server takes it for a week after the account left.
- Fresh keys for each conversation where anything was said since the last, once a day by default (`[keys] refresh_hours`, 4 to 168), and taking out devices that stayed away 90 days by default (`[keys] idle_days`, 30 to 365). Each member's device takes out only devices it saw nothing from for that long itself. Owners change both from the apps, in the server settings.
- Dues across servers: a server sends the hubs it has live links to its accounts' new signed device lists and its closures, unless the account is local to it, and the hub raises them in the rooms the account is in. A closed account's directory entry carries its closure to other servers, and a device looking it up from another server gets the closing server's published keys with it.
- The server signs a closure of an account its staff delete or disable, with the server key federation uses, which it now makes the first time it starts and sends to devices at login. Members take the account's devices out on it, in the channels the server can name and, from the account's directory entry, everywhere else. A suspension takes nobody out. Enabling the account forgets the closure.
- The apps of an invite-only channel's Admins and Owners have Kick and change key: a kick, and at once a move of the channel to a new key.
- An Admin of a channel can move it to a new key, as an Owner can: after a ban from an invite-only channel, and when a guest pass ended. Making a channel public or invite-only, and opening it to other servers, are an Owner's. Someone who is neither Admin nor Owner is told "Only the channel's admins and owners can change its key."

### Server staff

- Server staff roles, Owner, Admin and Moderator, each allowed what its role may do, with `user add --moderator`, `user make-moderator` and `user remove-moderator`; Owners change the server's settings and its name from the apps.
- Moderation tools for staff: every channel with its Owners and members, closing a channel, removing someone from one or letting them back in, and blocked channel names.
- Bot marks that Admins approve, announcements, the message of the day, and restarts planned ahead and told to everyone in time.
- Warnings, suspensions and keeping an account out of public channels. A Moderator warns an account, and its apps show the warning once. An Admin suspends an account for one minute to five years: it cannot log in, is not in the directory, and is told until when and why. A Moderator keeps an account out of public channels, wherever they are hosted, or an account of another server out of this server's public channels.
- Staff act on nobody at their own role or above, and that holds for ending a suspension, letting an account back in, and disabling or enabling an account. A suspended staff member does nothing as one of the staff and has no session on the web pages.
- Operator commands: `user warn NAME TEXT`, `user suspend NAME --for TIME [--reason TEXT]`, `user unsuspend NAME`, `user restrict NAME [--reason TEXT]` and `user unrestrict NAME`, each with `--report ID` where it answers a report. `user list` shows who is suspended and who is kept out.
- Server staff use public references or a verified report to suspend, lift or delete. Individual channel membership stays with channel staff.
- Removed the operator's direct room, ticket, report and reset commands. `channel capacity` shows aggregate usage.
- An account that server staff keep out, or a channel they suspend, while the account is opening the channel: the account is put out as it comes in.
- `audit list` is the record of what the staff did: what they did with reports, warnings, suspensions, accounts kept out of public channels, `user disable` and `user enable`, channel suspensions, and blocking and unblocking from a channel.

### Reports

- Reports: anyone can report a person or a channel to the server's staff, with what happened, a note, and the items they chose to include as plain text and plain recordings. Reports are never logged and never hold a signed message. A reporter can take a report back, and is told once when the Moderators have looked at it, never what they did.
- A report the server does not take is answered by its id, with the reason, so that the app can keep it as a draft.
- A second report from the same account about the same person or channel within a day is added to the first, while that one is open: its items and its note. The staff read one report. What is added counts against `[reports] max_bytes` together with what the open report holds.
- A member of the staff is not shown a report about their own account, in the apps or on the `/admin/reports` page, and cannot resolve, delete or pass it on: "That report is about your own account. Someone else on the staff handles it." A report about one of the staff is for the staff above them, and a report about an Owner for the other Owners or the command line.
- Staff case summaries and evidence are separate. The server checks access again before a read or download. Private room ids stay out of staff responses and audit output.
- The `[reports]` section: how long reports, their summaries and the record are kept (`keep_days`, `open_days`, `summary_days`, `audit_days`), how many one account may send (`per_hour`, `per_day`), and the largest report (`max_bytes`). Every setting in it has a default. An account made in the last day sends one report a day.
- A report made in a channel on this server only (`&Name`) does not name that channel as `#Name@domain`, and the name is not passed on. A report of a local account that the staff pass on goes without the account's name.
- Deleting an account withdraws its open reports that the staff passed on to another server: that server is told to withdraw its copy.

### Other servers

- Federation, off by default in the `[federation]` section: the server's signing keys, published in the discovery document, replaced every year and revocable; signed requests between servers under `/s2s/1`, and a fetch of a server's discovery document when it says its keys changed, one fetch at a time and never a notice lost; allow and block lists with a block file, and limits for each server; and `federation list`, `block`, `allow`, `unblock`, `forget`, `rotate-key`, `revoke-key` and `ping`. Blocking a server with `federation block` also deletes its waiting notes and what was kept of its accounts.
- To turn federation on, also pass `/s2s/` through nginx, with the WebSocket at `/s2s/1/ws` in a location of its own, and pass `/.well-known/hermod` on from the people's domain instead of serving a copy. Talking across servers needs `[quic]` on, and its UDP port, 7373 by default, open to other servers.
- Pairing tickets. `hermod-server federation pair create` prints a single-use ticket that lasts 30 minutes (`--minutes`, up to a day), and an Owner can make one in an app. The other server's operator runs `hermod-server federation pair use` and enters the ticket on standard input. The two servers then prove their domains to each other with signed messages and each puts the other on its allow list. The server keeps only the ticket's hash, never logs a ticket, and writes each ticket and each pairing to the record of what the staff did. `federation pair list` and `federation pair revoke ID` list and revoke open tickets. Pairing lifts no block, and a server whose federation is off makes and takes no ticket.
- A request from a server that is not on the allow list is looked at only if it holds a ticket this server made: otherwise nothing of the sender is fetched or kept, and it is answered as any server this one does not talk to. When another server uses a pairing ticket, the Owners are told: "example.net used a pairing ticket: it is on this server's allow list. The pairing is complete when example.net has checked this server's answer."
- Across servers, with federation on: people look up accounts and public channels on other servers through their own, and contact requests and channel invites reach people there. Limits for each in `[federation.limits]`: `lookups_per_minute`, `notes_per_minute` and `notes_per_sender_per_minute`.
- Conversations across servers: people on two servers share contacts' conversations and channels with messages, nudges, status and stored history. One server hosts each conversation and the others pass their people's requests on over one WebSocket for each pair of servers, at `/s2s/1/ws`. Each server keeps the encrypted history for its own people, and push addresses never leave a device's own server.
- The server starts no conversation for an account of another server. Such an account opens only a room that one of this server's accounts started, and is answered "You do not have access to that conversation." for any other.
- Only an account of this server gives a channel that this server hosts a public name. An Owner of the channel on another server is told "Only an account of example.org can make a channel public there." An Owner on this server makes the channel public.
- The public list across servers: `POST /s2s/1/channels` gives the public list to a server this one talks to, without the channels that take nobody from it, and `POST /s2s/1/ask` takes a request to join from an account of another server. A channel lookup says when a name is a listed invite-only channel. If a public channel should not be seen from another server, limit the servers it takes people from with `channel allow-server`: the list leaves it out for the others.
- Channel staff across servers: a channel's Owners, Admins and Moderators act from any server. What they sign for one request names the hosting server, their address and the time, and the hosting server takes each signature once, within 2 minutes of its clock. A server also keeps its own people out of a channel on another server that bans them. A channel's rules can ban a whole server, written `@example.net`, and rules that ban a bare name are refused: "A ban names a whole address, like kim@example.org, or a whole server, like @example.org."
- A channel's staff on another server sign the deletion of someone's item for that item, by its hash. Their own server passes the request on and names the item by number, and the deletion deletes only the item they signed for.
- Talking across servers: the server that hosts a conversation gives the floor to people on any server and passes each talker's audio on, one copy for each other server, over a QUIC voice link between the two servers, on the same UDP port the apps use. A lost packet costs the audio in it and never holds up the audio behind it. The link is opened with a one-use ticket from a signed request, `/s2s/1/quic-ticket`, and audio never goes over the WebSocket between servers: without QUIC, nobody talks across them. A talker's own server plays the audio to its own people without that detour. Stored voice messages reach every server with people in the conversation, in parts that each fit one frame of the link, and each server pushes to its own devices when someone starts talking, told by the hosting server on the link or at `/s2s/1/wake`: a device at most once every 30 seconds about the conversations one other server hosts. What a server keeps of the conversations that any one other server hosts takes at most a quarter of `[history] voice_total_mb` and `text_total_mb`, and the oldest of that server's go first.
- A following server holds audio that reaches it over the voice link before the turn's start reaches it over its live link, up to 100 frames for a second, and passes it on after the start, instead of dropping it: the two links do not keep each other's order.
- Lookups of accounts on other servers are answered from what the server kept of the last answer for 5 minutes, unless a device asks for a fresh one (`fresh`), as it does when a member shows a device the answer did not have. The server then asks again, at most once in 2 seconds for one account: a fresh lookup sooner waits for the rest of that time.
- A server that cannot be reached misses nothing for 24 hours: the hosting server holds what a conversation keeps for it, encrypted, and its people are told of a gap when something had to be dropped. Limits under `[federation.limits]`: `link_requests_per_second` (100), `link_connections` (2000), `queue_megabytes` (64) for each server and `queue_total_megabytes` (1024) for all of them together. One server brings in at most `link_connections` accounts the hosting server had not seen before in an hour, and has one link.
- A hosting server numbers what it sends to other servers from the time it starts, and asks each server what it has before it sends anything. A database that was put back from a copy, or made anew, therefore sends nothing under numbers the other servers have passed, and nothing that waits is dropped as old or deleted unsent. If its clock was behind too, it numbers what waits anew when another server says it has later numbers.
- Which servers a channel takes people from: a channel with a list takes people only from the servers on it. Its Owners and Admins set the list in the channel's signed rules, and the operator sets one for a public channel with `channel servers`, `channel allow-server`, `channel remove-server` and `channel any-server`. The server refuses people of a server that is left out, puts them out when a list changes, stops sending that server the channel's conversation, tells it to delete what it kept, and answers its lookups of the channel as if there were none.
- The accounts of one other server hold at most half of a channel's places, rounded up, and at most 25 of the 100 requests to join that wait for one channel, so one server cannot fill a channel or its requests with accounts it made up. This server's own accounts are not held to a share. An account that is refused for its server's share is told so: "General on example.org takes no more members from example.net: it has 500 members from there, the most it allows one other server."
- A server with nobody left in a channel is not sent that channel. When the last account of another server in a channel is banned, your server stops at once: it drops what waited for that server of the channel and tells it to delete what it kept. The same holds when your staff block the account from the channel, when you cut the account off with `federation block-account`, and, for a public channel, when your staff keep the account out of public channels.
- `hermod-server federation block-account ADDRESS` cuts one account on another server off: its contact requests and channel invites are dropped, this server's people cannot send it any and are told "Your server does not talk to ADDRESS.", and it opens no conversation this server hosts. `federation unblock-account ADDRESS` undoes it. It does not reach conversations that other servers host, because a server is not told who else is in those, and it does not stop lookups, because a lookup does not say who asks.
- Limits on what a server that hosts conversations for your people may send to yours, under `[federation.limits]`: `hub_events_per_second` (500), `hub_kilobytes_per_second` (1024) and `hub_deliveries_per_minute` (6000). Stored messages past a limit stay with that server, which sends them again. A server that sends more room events or bytes than allowed has its link closed and opened again after a minute, and the log says which limit it was. What it sends while no link is open counts against `hub_kilobytes_per_second` too.
- A limit on what one server sends over its link, `federation.limits.link_kilobytes_per_second`. A server is allowed 200 refusals on its link at once, and one more for each third of a second that passes; past that it loses the link for 5 minutes, and the log says so. Audio that another server sends past the limit counts as refused requests do: after 200 dropped pieces of audio in a minute the server loses its voice link and its link, and may not open either for 5 minutes.
- A group's ratchet tree crossing a link, to a device that joins the group or from one, counts against `federation.limits.tree_kilobytes_per_second` (8192), and not against `link_kilobytes_per_second`, `hub_kilobytes_per_second` or `hub_events_per_second`: a tree near the largest is several megabytes, and two joins at once closed the link for everyone on it.
- Each wait between tries to reach another server has a random part, up to as long again, so servers that lost the same server at the same moment do not all come back at the same moment.
- Reports across servers: a report says whether the reporter lets the staff pass it on to the staff of the server the reported person or channel is on, or of the server that hosts the conversation, and whether with the reporter's address and note. The apps keep a report on its reporter's server unless the reporter says that it may be passed on. When your staff pass on a report whose reporter did not choose that, they are told "The reporter did not allow report ID to be passed on to example.net."
- Authorized reviewers can forward a report with the reporter's permission.
- A report from another server is written down before the server that passed it on is answered, so an answer means it is kept, also through a restart. At most 256 reports and withdrawals from other servers wait to be worked through, and at most 64 from any one server. It is kept with the server it came from, held to the sizes of any report and to `[reports] max_bytes`, kept once if it is sent twice, and each server is held to `federation.limits.reports_per_hour` and to 100 reports kept. Past 1,000 reports the server deletes resolved ones first, then those other servers passed on, and its own people's open reports last. When the reports from other servers are at their most, the server that has the most kept here loses its oldest. What is left of a report that another server took back is kept up to 100 for each server.
- A report or a withdrawal from another server is answered before it is kept or worked. At most 256 wait at once; past that the server answers status 503.
- Withdrawing a report across servers: when a reporter takes back a report that your staff passed on to another server, your server tells that server, which deletes what its copy held. Your server tries again every 5 minutes until that server answers. A report that is taken back or deleted while the staff are passing it on is withdrawn on that server too. A report that another server passed on to yours is withdrawn here in the same way, unless your staff resolved it already.
- With `federation.test_peers` set, the server writes a warning to its log each time it starts. The setting is for tests and works in every build.
- What the server remembers in memory of other servers is bounded: the documents of 4,096 servers, 10,000 channels found lately, and 500,000 proofs of accounts that were taken once. Past the last, an open with a proof it has not seen is refused until earlier ones are forgotten.

### Push

- Push notifications for phones through a push app of the person's choice.
- Room for a channel of about 1,000 phones to be woken at once: 128 pushes at once, and 200 a second to one push service after a burst of 1,000. A push past these is dropped, and the log says how many, and which `[limits]` setting to raise, at most once a minute.

### Web pages

- Web pages with no JavaScript for accounts and Admins, optional at build time, and OAuth 2 for other apps, with scoped tokens that the account page lists and logs out.
- The admin pages link to an account's page with its name written as one path segment, so a name with `?`, `#`, `/` or `%` in it leads to its own page and forms.
- The pages for a report and for an account show the names and addresses in their headings, labels and buttons without control and format characters, as the lines of a report are.

### Operating the server

- QUIC first, on its own UDP port, with the WebSocket as the fallback; TLS 1.3 with post-quantum key exchange, with a certificate from an authority or one the server makes and pins.
- Stopping gracefully and crash reports. When a later version changes the layout of the database, the server updates it when it starts, after copying it beside itself (`backup_before_migrate` in `[database]`, on by default). Stop the server before restoring a copy.
- Proxies may name the client's address in `X-Forwarded-For` or `Forwarded`.
- Runs as its own system user and refuses to run as root, with a locked down systemd unit, an install script, and a Linux download for x86_64 and 64-bit ARM (aarch64, such as a Raspberry Pi) with a GitHub build attestation. Arch packages, from source or from the downloads, are in the hermod-pkgbuilds repository.
- Domains are held to what DNS takes, by the `idna` crate's strict rules. The server does not start with a `[server] domain` that has a label of more than 63 bytes, a name of more than 253 bytes, a label that starts or ends with a hyphen, or a number that reads as an IPv4 address written another way, such as `0x7f000001`. `hermod-server config init` refuses the same.
- Each build's version, commit and protocol, in `hermod-server --version`.
- Documentation for operators, in docs/.
- The defaults leave room for about 1,000 people on 2 cores and 2 GB of memory. Hermod hasn't been tested with many people yet, and the docs say so; the old tuning for tens of thousands is gone.

### Changed

- The server is under the GNU Affero General Public License, version 3 or later, instead of version 3 only, and the protocol crates it is built on under the MIT license or the Apache License, version 2.0, at your choice.

### Fixed

- `hermod-server user delete --help` says in plain words what is deleted, instead of "vault".
- The sample config and the systemd unit point to "Large servers" in docs/operating.md, where it is, instead of the README.
- `user make-admin` no longer says the role takes effect after logging in again: like the other role commands, it says a running server gives it to the person's open apps within 30 seconds.
- A message of the day from `motd_file` is held to the same 2,000 characters as `motd`: a longer one stops the server starting, with "server.motd_file PATH is longer than 2000 characters".
- A `create` or `commit` that is turned away is answered `rejected` for its room, whatever turned it away: being past a limit on the link, a server error, or the device's own server not reaching the hub. It was an error that named no room, and the device waited for an answer until it connected again, reading and sending nothing in the conversation.
- A member on another server keeps their place in an invite-only channel for as long as a member here does, a year after they last opened it: the server forgot the account, and the place with it, once their server had not connected them for 30 days.
- A `message` sealed in an epoch the room's group has left is turned away, with an error for its room that the device answers by sealing it again: whoever the change took out still holds that epoch's keys. Every refusal of a `message` now names its room.
- A new device list, or an account closed, for a server that hosts rooms this server's people are in reaches it even when no link is up to it then: it is kept, up to 1000 for each server, and sent once a link is up. It was lost, and a device taken off the list kept its place in that server's groups until someone looked the account up again.
- `banned` in place of `opened` carries the channel's signed state, so a member banned while their server was down sees that the ban is the staff's.
- Someone on another server who lets go of the floor straight after talking is heard to the end: the end of their turn no longer overtakes its last frames on the way to the channel's server, which dropped them. Their server says how many frames it sent, and the channel's server waits for them, for 250 milliseconds at most.
### Security

- Key transparency: the server keeps a log of its accounts' published keys and signed device lists, each entry stored with the change it logs, and signs a head of the log with its server key after each change. Entries name accounts by a VRF tag whose key never leaves the server. Every directory answer for its own accounts carries the proof that the keys and list given are in the log, and that the log grew from the size the device kept. The server's own accounts read its log's entries, or its frontier, to check what is logged for them. The log is kept in the database: restoring an older backup makes the log go back, which every device that saw it notices. With federation on, the server gives other servers the same proofs for its accounts, and its log's newest head and consistency proofs (`/key-log`); it passes another server's proofs on to its own people as they came, with that server's published keys, and asks that server again for a device that kept a head of another size.
- An account of another server cannot tell whether a channel on this server only has a given name. Looking the name up, asking to join it, opening its room and opening it with an invite link are answered as for a name or a room that nothing has, after the same lookups, so the time the answer takes does not tell the two apart. Giving a channel a public name is refused before the name is looked at, so the refusal for a name that is taken or too like another names no channel on this server only. A report from another server is answered before the server looks up whether it has the account or the channel.
- Names, notes and refusals that other people, other servers and reporters wrote reach the terminal, the log and the web pages without any Unicode control or format character, the marks U+061C, U+200E and U+200F and the characters that take no room among them, so a name or a refusal cannot be made to read another way or to look like another. That takes out the zero-width joiner and non-joiner too, so an emoji made of several joined together shows as those several, and some words in Persian and in Indic scripts join differently. What is stored is not changed.
- With federation on, what another server says when it refuses a request is written to the log and shown to an operator on one line, with no line breaks and no terminal escape sequences.
- With federation on, an address written as a hexadecimal or short number, such as `0x7f000001` or `10.0.0.0x5`, is no domain, as a dotted address is not. The server does not connect to one to pair or to look something up, which keeps connections to public addresses.
- An address on another server is compared in one way everywhere: in a restriction, a removal from a channel, a contact link's count of senders and the record of what the staff did. A name with letters outside ASCII, or written in another letter case, is the same account in all of them.
- An account that a listed channel bans, and that asks to join it, is answered as anyone is, each time it asks, so it is not told that it is banned. The server keeps such a request and never shows it to the channel's Admins.
