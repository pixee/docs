---
title: Preferences
slug: /configuration/preferences
track: both
content_type: guide
seo_title: Preferences -- Pixee Docs
description: Write security policy for Pixee at the organization, project, and repository levels, see the effective preferences each repository's analysis receives, and fix generation failures.
sidebar_position: 5
---

# Preferences

Preferences are the security policy document for Pixee. Admins write them in Markdown at three levels: the organization, a project, and a repository. Pixee applies them to every analysis. A preference can enable or disable rules, including an allowlist that admits only the listed rules. It can exclude paths, shape fixes, or guide triage. So a statement can change what Pixee analyzes, not only how it phrases a result.

Preferences are stored in Pixee. They are not committed to the repository.

## Levels

| Level        | Applies to                                                    |
| ------------ | ------------------------------------------------------------- |
| Organization | Every repository                                              |
| Project      | Every repository in the project, and no repository outside it |
| Repository   | That repository                                               |

A repository is in at most one project. A repository in no project has no project level.

**Precedence.** Where statements from different levels conflict, the most specific level wins: a project's statement wins over the organization's, and a repository's wins over both. Statements from the same level never override each other. If two statements in one level conflict, both reach the analysis (see [Conflict warning](#conflict-warning)).

### Where each level is edited

| Level        | Where admins edit it                                                                                                                                                           |
| ------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| Organization | The organization page, **Preferences** tab                                                                                                                                     |
| Project      | The project's details page, **Preferences** tab. It shows how many repositories the project applies to and the organization document it builds on.                             |
| Repository   | The repository's details page, **Preferences** tab. It shows the project and organization documents and the repository's [preview](#the-preview-and-each-results-preferences). |

The API and the [Pixee CLI](/api/cli) write the same documents:

| Command                          | Subcommands                                      |
| -------------------------------- | ------------------------------------------------ |
| `pixee organization preferences` | `get`, `set`, `history`                          |
| `pixee project preferences`      | `get`, `set`, `history`                          |
| `pixee repo preferences`         | `get`, `set`, `history`, `preview`, `regenerate` |

### Size, empty levels, and project changes

- Each level holds at most 250,000 characters.
- A new project has no preferences.
- Emptying a level removes it from what analyses receive. Its edit history stays readable.
- Adding a repository to a project, moving it to another project, or removing it from its project changes which project document applies to it. So does deleting the project.
- Deleting a project deletes its preferences and their edit history. Deleting a repository does the same for the repository's preferences.

### Who can edit

Only admins edit preferences when role enforcement is on: signed-in admins, service accounts in the admin group, and the deployment's shared API key, which the operator sets and which holds admin. With role enforcement off, every signed-in user holds admin and can edit. Every user can read every level, its history, the preview, and each result's preferences.

A save made with the shared API key doesn't name a person. The edit history shows its author as `api-token`. If you need every edit to name its author, use a service account in the admin group instead of the shared API key.

If another admin saved the level after you opened it, your save is refused and names who saved it and when. Select **Copy changes**: it copies your whole version of the level to the clipboard and reloads the level. Then make your change again in the reloaded text. Don't paste your whole copy over it, or you undo the other admin's save.

## Statements

A statement is one top-level block of a level's Markdown:

- a paragraph;
- a list item, together with its nested items;
- a heading;
- a code block;
- a table;
- a block quote;
- an HTML block;
- a thematic break (`---`).

A statement is the unit that applies or is overridden. Link reference definitions are not statements.

**A statement is overridden as a whole.** A statement that only partly conflicts with a more specific level is overridden in full. So write a series of cohesive statements, one decision per paragraph or top-level list item. Then an override removes only the decision it conflicts with. One large block is a single statement, and it is kept or overridden whole.

**Headings and thematic breaks are never overridden.** They give context to the statements around them.

**A level can't end in an unclosed block.** A level can't end in a fenced code block that is never closed. It also can't end in an HTML block whose closing marker is missing, such as an unclosed `<!--`, `<pre>`, `<script>`, or `<style>`. Pixee refuses the save and names the line where the block starts. Close the block and save again. An organization document saved before this rule existed may already end in such a block. Pixee still sends it unchanged while it is the only level that applies. Once a project or repository level also applies, generation fails until the block is closed.

### Example

| Level                   | Statement                                                                                                   |
| ----------------------- | ----------------------------------------------------------------------------------------------------------- |
| Organization            | "Use parameterized queries for all SQL."                                                                    |
| Payments project        | "Always prefer the ESAPI library to mitigate path traversal."                                               |
| payments-api repository | "ESAPI is not compatible with this repository; use our internal FooBar library to mitigate path traversal." |

The analysis of payments-api receives "Use parameterized queries for all SQL." and the repository statement, in their authors' words. That is all the document shows in **As received**, the view the preview opens on, though the count above it reports one overridden statement. Its **Annotated** view shows the project statement struck through and overridden by the repository statement, with the reason "The repository says ESAPI does not work there and names FooBar for the same purpose."

A repository statement such as "No organization preferences apply to this repository." overrides every organization statement except headings and thematic breaks. The statement itself reaches the analysis as written.

## Effective preferences

For each analysis, Pixee uses one effective document per repository.

1. The reasoning model the operator configures in the admin console decides which statements a more specific level overrides. In this role the preview and error messages call it the synthesis model.
2. Pixee then assembles the document itself, not the model. It takes each level's own text in the order organization, project, repository, separates the levels with a thematic break (`---`), and leaves out the overridden statements.

So every statement in the effective document is a statement from one of the levels, in its author's words, once.

**Pixee checks the document before using it.** The check uses no model. It confirms that every statement either appears unchanged, once, or is listed as overridden by a statement from a more specific level. It also confirms that no repository statement, heading, or thematic break is overridden. Pixee doesn't use a document that fails the check.

**One level, no model.** When only one level is non-empty, the effective document is that level's text, unchanged, and no model runs. A repository with only the organization document receives exactly what it received before project and repository preferences existed.

**Generated only when needed.** Pixee generates the document before an analysis only when none exists for the repository's current inputs:

- the current version of each non-empty level, including the repository's project's level, so moving the repository into, out of, or between projects with non-empty preferences changes the inputs;
- when more than one level is non-empty, also Pixee's synthesis version, the reasoning model, and the effective document's length limit.

Repositories with the same inputs share one document. After an upgrade that changes the synthesis version, or a change of reasoning model, each repository with more than one non-empty level regenerates its document at its next analysis.

**The analysis receives only the statements that apply.** It doesn't receive level labels, overridden statements, or reasons. Those appear in the **Annotated** view of the preview and of each result's **PREFERENCES** tab, in `pixee repo preferences preview`, and in the API.

**Length limit.** The effective document can be at most 250,000 characters by default. Operators can change this with the Helm value `platform.preferences.maxEffectiveCharacters`. The limit applies only when more than one level is non-empty. If analyses often wait for other repositories' preferences to be generated, operators can raise `platform.preferences.generationConcurrency` (default 2).

## The preview and each result's preferences

**Effective preferences.** A repository's **Preferences** tab shows **Effective preferences**: what the repository's next analysis receives. Above the document, it lists the version and author of each level it was built from. When only one level applies, the preview names that level and says it is used unchanged.

The document has two views, and the preview opens on **As received**:

- **As received** shows the exact text the analysis receives: the statements that apply, with no level labels and no overridden statements.
- **Annotated** groups the statements by level and labels each with its level, except headings and thematic breaks, which carry no label. Each overridden statement stays in place, struck through and tagged **Overridden**, followed by every statement that overrode it and the model's one-sentence reason.

**When generation fails,** the preview shows the cause, the error's detail, the levels involved with their sizes, and what to do (see [When preferences can't be generated](#when-preferences-cant-be-generated)). A failed **Regenerate** never replaces a document that is already ready for the same inputs: the preview says the latest regeneration failed, and analyses keep using the ready document until a regeneration succeeds.

**Out of date.** The preview says when it is out of date, because its inputs changed: a level, the repository's project, the reasoning model, the length limit, or Pixee's synthesis version. The next analysis combines the levels again. An admin can select **Regenerate** to see the result now.

**Each result's PREFERENCES tab.** Each analysis result's **PREFERENCES** tab shows the document that analysis used, with each level's version and author, and the model and synthesis version when a model ran. It has the same **As received** and **Annotated** views, and also opens on **As received**. It keeps showing that document after the levels change. Results from before project and repository preferences show the text they used, without levels.

**History.** Each level's **History** shows the level's latest 10 versions, newest first: who saved each one, when, the diff against the previous version, and the full text. A save of identical text records no new version. Older versions don't appear in **History**, but the API and the CLI return every version. The level's `history` command, such as `pixee organization preferences history`, lists every version, and `--version-number <n>` prints that version's text. The organization's history starts with the version in force when Pixee was upgraded to the release that added project and repository preferences.

## Conflict warning

When an admin saves a level, Pixee asks the reasoning model whether any statements in that level conflict with each other. It shows each conflicting pair with a one-sentence reason. The warning never blocks the save, and both statements of a pair apply. To resolve a conflict, reword one of the statements.

Pixee checks a level only when it has at least two statements other than headings and thematic breaks.

If the check fails or times out, the save still succeeds, and the editor says the check did not run. The check also doesn't run when no reasoning model is configured, and the organization version copied in at upgrade starts unchecked. An admin can select **Check again**.

The repository preview shows the conflict check of every level it was built from, and marks each level whose check did not run. In both of the preview's views, a warning icon marks each statement of a conflicting pair when both statements reach the document, and a level's count of conflicting pairs links to those marks. When none of a level's pairs has both statements in the document, for instance because a more specific level overrode one of them, its count says "none in this document" and has no link; read those pairs in that level's editor or **History**.

## When preferences can't be generated

If the reasoning model is rate limited, returns a server error, or doesn't answer in time, Pixee retries. Meanwhile the repository's analyses wait in the queue for up to two hours, the same time an analysis already waits when analysis capacity is busy. If generation still fails, the analysis fails with an error that names the cause and the levels involved, and links to the repository's preview. A failed analysis is not retried on its own: once the cause is fixed, rerun the analysis. Pixee never falls back to a document built from earlier inputs.

The organization **Preferences** tab and each project's **Preferences** tab show how many of their repositories have no ready document for their current inputs because the latest generation failed, with links to those repositories' previews. A failed **Regenerate** beside a ready document isn't counted, and neither is a failure for inputs that have since changed.

| Cause                                                                                                    | What to do                                                                                                                                                                                                                                                                                 |
| -------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| The reasoning model was unavailable or didn't answer in time, or generation stopped when Pixee restarted | Analyses wait and try again for up to two hours. Regenerate from the preview to try now. An analysis that waited the full two hours fails; rerun it once the model is back.                                                                                                                |
| The reasoning model returned an error                                                                    | The next analysis tries again. Regenerate first to confirm it succeeds. If the error names HTTP 401 or 403, or says the quota is exhausted, an operator must fix the model's API key or quota first.                                                                                       |
| The model's overrides failed Pixee's check                                                               | Analyses of the repository fail until a level changes or an admin regenerates. Regenerate; if it fails again, reword a level.                                                                                                                                                              |
| The combined preferences are too long                                                                    | Analyses fail until a level is shorter. The error names each level and its size; shorten one, or have an operator raise `platform.preferences.maxEffectiveCharacters`. This also happens when the levels exceed the synthesis model's own context window; then only a shorter level helps. |
| A level ends in a block that is never closed                                                             | Analyses fail until the block is closed in the level named.                                                                                                                                                                                                                                |
| No reasoning model is configured                                                                         | Analyses fail until an operator sets the reasoning model in the admin console.                                                                                                                                                                                                             |

To have Pixee benchmark synthesis on a particular reasoning model, contact your account team.
