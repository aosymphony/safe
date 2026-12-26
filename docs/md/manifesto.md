# The safe manifesto

**AO holds references, never secrets.**

safe is the secrets and key layer of AO: every component asks safe for a credential or a key by its reference, and the estate decides which vault, PAM or key manager answers.

## Values

- **References** over values in configuration.
- **The customer's vault** over a vault of AO's own.
- **Fail closed** over convenience.
- **Attributable access** over anonymous reads.
- **One reference model** over one syntax per family.

## Propositions

- **1.1** No secret or key value appears in AO configuration, logs, job definitions, the asset graph or packages; a package carries only a wrapped data key.
- **1.2** A value lives in AO memory only, briefly, in a type that cannot be printed, cloned or serialised, and is zeroised when dropped.
- **1.3** A worker that holds a value writes no core dump and cannot be attached to.
- **2.1** A request succeeds only if AO's policy and the backend's own ACLs both allow it.
- **2.2** Without a rule that allows it, a request is refused.
- **2.3** A value is released only to a worker executing a job, never to the GUI or the command line.
- **2.4** Destroying a key needs the highest assurance, four eyes and a ticket, and is refused while a package under it is on legal hold.
- **3.1** Every access is a line in a hash-chained audit, naming the principal, the job, the reason and the reference, never the value.
- **3.2** Inside a workflow run the run's own audit names the secrets its steps used.
- **4.1** Banks keep their vault and their key manager; AO adapts to them.
- **4.2** The development driver never runs in a production build.
- **4.3** A command that is not built says so and fails; it never pretends to succeed.

## Maxims

1. *Ask safe; never keep.*
2. *A reference prints; a value never does.*

## Where the promises stand

- Three promises are not fully kept today; the others stand as written.
- Proposition 1.1, partly kept: safe resolves references, refuses inline values and seals a package's data key; AO's own configuration on its nodes still keeps its secrets as private files, because the store there (OpenBao) is installed but not initialised. The missing work: the store taken into service and the files moved into it.
- Proposition 1.3, not yet kept: the hardening of the process (no core dump, no debugger attached) is built, but no program calls it. The missing work: the workflow engine's workers and `aoex safe` calling it at their start.
- Proposition 2.4, partly kept: destroying a key version needs a ticket and, on a production system, four eyes, and is refused while a file under it is on legal hold; the highest assurance is asked only where the estate's policy says so. The missing work: the highest assurance required by default.
