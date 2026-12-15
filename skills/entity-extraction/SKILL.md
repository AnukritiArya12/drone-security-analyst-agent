---
name: entity-extraction
description: Clause-level extraction of vehicles, people, packages, animals, activity verbs, license plates/IDs, and entity-specific authorization from simulated frames.
---

# Skill: Entity, Activity, Identifier & Authorization Extraction

## 1. Purpose & Responsibilities
This skill documents how `src/analyzer.py` (`FrameAnalyzer`, `build_entity_key`) parses simulated textual frame descriptions into structured `Detection` objects and builds conservative cross-frame context without cross-clause bleeding or false identity merging.

## 2. Code Relationship & Execution Mode
- **Primary Module:** `src/analyzer.py` (invoked by `DroneSecurityAgent._node_frame_analysis` and `_node_context_analysis` in `src/pipeline.py`).
- **Shared Helper:** `build_entity_key()` is also imported by `src/behaviour.py` and `src/rules.py` so entity keys remain identical across all pipeline stages.
- **Execution Mode:** 100% deterministic Python + regex. No LLM or computer-vision model is used. This file is operational documentation.

## 3. Input Fields
`FrameAnalyzer.analyze(frame: VideoFrame)` reads:
- `frame.frame_id: int`
- `frame.description: str`
- `frame.telemetry.timestamp: str`, `frame.telemetry.zone: str`

## 4. Step-by-Step Processing Logic
1. **Empty Check:** If `frame.description.strip()` is empty, return `[]`.
2. **Clause Splitting (`_split_clauses`):** Split `frame.description` on `,`, `;`, `\bwhile\b`, and `\band\b` (case-insensitive) so each entity's activity, identifier, and authorization stay isolated.
3. **Per-Clause Extraction:**
   - **Identifier (`_extract_identifier`):** `\b(?:plate|tag|id)(?:\s+#?|\s*#\s*)([A-Za-z0-9-]+)\b` (requires whitespace or `#` so `"idling"` never matches `"id"`). Bound only to `vehicle` or `person` in that clause.
   - **Authorization (`_is_clause_authorized`):** Rejects `\b(?:unauthorized|not\s+authorized)\b` (`False`), then matches `(?<!un)\bauthorized\b` (`True`). Applied only to `person` or `vehicle` in that clause.
   - **Entities (`_extract_entities`):**
     - `vehicle`: `[Color] [Make] [Model/Type]` (also supports make-only like `"Blue Ford"`).
     - `person`: `\b(person|intruder|driver|someone|man|woman)\b` → `"Person"`.
     - `package`: `\b(package|parcel|box)\b` → `"Package"`.
     - `animal`: `\b(dog|cat|animal|deer)\b` → `"Animal"`.
   - **Activity (`_extract_clause_activity`):** Matches word-boundary verbs in priority order (`loitering`, `climbing`, `idling`, `dropped off`, `entered`, `parked`, `walking`, `spotted`) within **that clause only**, defaulting to `"spotted"`.
4. **Conservative Context (`build_context`):**
   - Confirmed identity key: `"{label}|{identifier}"` (e.g., `"blue ford f150|abc-123"`).
   - Generic unnamed `person` key: `"{label}#frame-{frame_id}"` (never merged across frames).
   - Unplated `vehicle` key: `"{label}"` (marked unconfirmed in `context_notes`).

## 5. Expected Output Structure
List of `Detection(frame_id, timestamp, zone, object_type, label, activity, log_message, raw_description, identifier, authorized)`.

## 6. Edge Cases & Limitations
- Multiple vehicles in one frame in separate clauses receive independent labels and identifiers.
- Two entities in the exact same clause (without `,`/`and`/`while`) share that clause's verb/identifier/auth.
- Unrecognized vehicle makes/models outside the regex vocabulary fall back to generic types (`truck`, `van`, `sedan`, `suv`, `car`, `vehicle`) if present, or are not extracted.

## 7. Concrete Input → Decision → Output Examples
- **Input:** `"A blue Ford parked near the garage, while a person was climbing the fence"` (`11:00`, `garage`)
  - **Output:** `Detection(label="Blue Ford", activity="parked", authorized=False)` and `Detection(label="Person", activity="climbing", authorized=False)`.
- **Input:** `"Authorized person walking in restricted warehouse, while unauthorized person loitering"` (`23:10`, `restricted warehouse`)
  - **Output:** Person 1 (`authorized=True`, `walking`); Person 2 (`authorized=False`, `loitering`).
