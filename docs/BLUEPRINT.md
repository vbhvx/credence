# [Project Name]: Engineering Blueprint

> One-line description.

| Field | Value |
|---|---|
| **Status** | Idea / In progress / Shipped |
| **Archetype** | A end-user · B developer platform · C data viz · D engine/library (see `App_Structure_Standard.md`) |
| **Programme** | P1 to P8 (see `Project_Idea_List.md`) |
| **Related files** | Build plan, case study, repository |
| **Safety boundary** | e.g. simulation only, public data only |

Fill the 12 stages in order. **Do not start stage 10 (implementation) until stages 1 to 9 are written.** Keep every stage short and testable; if a stage is empty, the project isn't understood yet.

---

## 1. Understand the problem
- **Users:** who, and their situation
- **Problems:** what hurts today, in their words
- **Use cases:** the 3 to 5 that matter
- **Constraints:** time, data, legal, platform, budget
- **Non-goals:** what this will not do

## 2. Define requirements
- **Functional requirements** (numbered `FR-1…`)
- **Non-functional requirements** (numbered `NFR-1…`: performance, reliability, security, accessibility, cost)
- **Acceptance criteria:** one testable sentence per requirement

## 3. Identify invariants
Things that must **always** be true, whatever happens. Number them `INV-1…`. Include permission rules, data rules and (where relevant) money rules. Each invariant needs a way to check it automatically.

## 4. Design the architecture
- **Components** and what each owns
- **Boundaries** (what may call what)
- **Communication** (sync calls, queues, events)
- **Diagram**
- **Decisions and rejected alternatives**

## 5. Design the data model
- **Entities and relationships**
- **Schemas, constraints and indexes**
- **Data lifecycle** (creation, retention, deletion)

## 6. Design interfaces and contracts
- Frontend routes · API endpoints · service interfaces · events · external contracts (provider APIs)
- Error format and versioning rules

## 7. Design business logic
- Rules · workflows · validations · state machines · permission checks

## 8. Map data and control flows
- Trace the 2 to 3 most important requests from entry to storage and back
- Where data is transformed, where decisions are made, where events are emitted

## 9. Identify failure and security cases
For each: **what happens, what must still hold, how it is handled, how it is tested.**
- Unauthorized access · concurrency · duplicate operations · timeouts · dependency failure · malformed input · abuse

## 10. Implement incrementally
- Vertical slices, each delivering one working end-to-end workflow
- Slice order and the demo after each slice

## 11. Test and verify
- Invariant tests · integration/contract tests · edge cases · end-to-end · failure drills · load (measured only)
- A traceability table: requirement → invariant → test

## 12. Deploy and observe
- Environments · deployment steps · logs, metrics, traces · alerts · runbook
- Documentation · **known limits** · what you would improve next, driven by evidence

---

## Definition of done
- [ ] Stages 1 to 9 written before code
- [ ] Every invariant has an automated check
- [ ] Every failure case in stage 9 has a test or a drill
- [ ] Deployed, observable and documented
- [ ] Limits stated honestly; outreach cites only what exists
