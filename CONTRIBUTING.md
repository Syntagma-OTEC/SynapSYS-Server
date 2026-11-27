# Contributing

Patches welcome. This file covers the parts that are specific to this project;
everything else is ordinary.

## Before your first pull request

Read [CLA.md](docs/CLA.md) and sign off your commits:

```bash
git commit -s
```

You keep the copyright in your work. The sign-off grants the Project Owner
permission to ship it, including under a licence other than the AGPL — the file
explains why that matters and what it cannot do.

## Building and testing

See [BUILD.md](docs/BUILD.md). Both repositories have a `runtest.sh`:

```bash
./runtest.sh
```

**Every test must pass before a pull request is opened.** If you change anything
under `src/network/`, `src/utils/` or the crypto paths, add a test for it — that
part of the codebase is covered deliberately and thoroughly, and a change there
without a test will be sent back.

## What gets reviewed hardest

Anything that touches key material, the wire protocol, or what the server can
read. Not because contributors aren't trusted, but because SECURITY.md makes
specific claims to users about what an operator can and cannot see, and a change
that quietly weakens one of them is the worst kind of bug this project can ship.

If your change alters any of those properties, say so in the pull request
description and update [SECURITY.md](SECURITY.md) in the same change.

## Style

Match the file you are editing. The codebase has a consistent voice: comments
explain *why*, not *what*, and they say when something is deliberate. Doc
comments on public members, none needed on the obvious ones.

Commit messages: a short imperative subject line, a blank line, then prose
explaining the reasoning. Reference the behaviour that changes, not the lines
that moved.

## Client and server are separate repositories

They share the wire protocol (`SecureProtocol.h`, described in docs/PROTOCOL.md),
the crypto headers and most model headers. `src/shared/SHA256SUMS` lists every
file that must stay byte-identical on both sides. **A change to one of them must land in both
repositories.** Make the same edit in both, rewrite the manifest in both with

    cmake -DROOT=. -DUPDATE=ON -P src/shared/CheckManifest.cmake

and open both pull requests, each linking the other. The `shared_manifest` test
fails when a listed file changed without the manifest.

## Naming

- Folders are lowercase and say what they hold. No catch-all folders.
- An `I` prefix only for a plain interface with no Qt base (`IUserPrompts`, `IDmKeyStore`).
- A data seam a view reads through ends in `Source` (`ChannelSource`, `CalendarSource`).
- Text sealed under a channel's key goes through a codec (`ChannelTextCodec`). "Seal" means
  authenticated encryption only.

## Interfaces

An interface needs two implementations, or one and a test fake. One with a single
implementation and no fake is removed in review: write the class, and add the interface
when the second implementation comes.

## Adding a channel type

In both repositories, in one change each:

1. Server: the type in `model/ChannelType.h` (on the manifest) and a handler in
   `controller/handlers/` for its requests, with the permissions it checks.
2. Client: a row in `model/ChannelTypeInfo.h` (its name, what it is for, what a template
   may hold of it).
3. Client: a controller deriving `ChannelTypeController`, which owns the bar buttons while
   the channel is open.
4. Client: its view in `ui/channels/<type>/`.
5. Client: what it may do, as `ChannelAction` values answered by the channel source's
   `can()`, so a hub channel of the same type works by giving its own answers.

## Reporting security problems

Not here. See [SECURITY.md](SECURITY.md) — email
**security@syntagma.site** rather than opening an issue.

## Scope

Small fixes: just send them. Anything larger — a new protocol message, a
dependency, a change to how data is stored on disk — open an issue first. It
saves you writing something that then has to be rewritten for reasons that were
not visible from outside.
