"use strict";

const fileInput = document.getElementById("fileInput");
const browseButton = document.getElementById("browseButton");
const dropZone = document.getElementById("dropZone");
const processing = document.getElementById("processing");
const errorBox = document.getElementById("errorBox");
const results = document.getElementById("results");
const caseFilename = document.getElementById("caseFilename");
const summaryCards = document.getElementById("summaryCards");
const newAnalysis = document.getElementById("newAnalysis");
const tabs = document.querySelectorAll(".tab");

let analysisData = null;


function escapeHtml(value) {
    const div = document.createElement("div");
    div.textContent = String(value ?? "");
    return div.innerHTML;
}


function formatBytes(bytes) {
    if (!Number.isFinite(bytes)) {
        return "Unknown";
    }

    if (bytes < 1024) {
        return `${bytes} B`;
    }

    if (bytes < 1024 * 1024) {
        return `${(bytes / 1024).toFixed(2)} KB`;
    }

    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}



function formatPdfDate(value) {
    if (
        value === null ||
        value === undefined ||
        value === ""
    ) {
        return "—";
    }

    const original =
        String(value).trim();

    /*
     * PDF date format:
     *
     * D:YYYYMMDDHHmmSSOHH'mm'
     *
     * Example:
     * D:20250502083332-03'00'
     */

    const match = original.match(
        /^D:(\d{4})(\d{2})?(\d{2})?(\d{2})?(\d{2})?(\d{2})?(?:([Z+\-])(\d{2})?'?(\d{2})?'?)?$/
    );

    if (!match) {
        return original;
    }

    const [
        ,
        year,
        month = "01",
        day = "01",
        hour = "00",
        minute = "00",
        second = "00",
        zone,
        zoneHour,
        zoneMinute
    ] = match;

    const monthNames = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December"
    ];

    const monthIndex =
        Number(month) - 1;

    if (
        monthIndex < 0 ||
        monthIndex > 11
    ) {
        return original;
    }

    let timezone = "";

    if (zone === "Z") {
        timezone = "UTC";
    } else if (
        zone === "+" ||
        zone === "-"
    ) {
        timezone =
            `UTC${zone}${
                zoneHour || "00"
            }:${
                zoneMinute || "00"
            }`;
    }

    return `${
        monthNames[monthIndex]
    } ${
        Number(day)
    }, ${
        year
    } · ${
        hour
    }:${
        minute
    }:${
        second
    }${
        timezone
            ? ` · ${timezone}`
            : ""
    }`;
}


function valueOrDash(value) {
    if (
        value === null ||
        value === undefined ||
        value === ""
    ) {
        return "—";
    }

    return value;
}


function boolLabel(value) {
    if (value === true) {
        return "Yes";
    }

    if (value === false) {
        return "No";
    }

    return "Unknown";
}


function shortHash(value) {
    if (!value) {
        return "Unavailable";
    }

    if (value.length <= 24) {
        return value;
    }

    return `${value.slice(0, 12)}…${value.slice(-12)}`;
}


function getIndicatorCount(
    indicators,
    key
) {
    return Number(
        indicators?.[key] || 0
    );
}


function tableFromObject(object) {
    const entries = Object.entries(
        object || {}
    );

    if (!entries.length) {
        return `
            <div class="empty-state">
                No artifacts found in this section.
            </div>
        `;
    }

    const rows = entries.map(
        ([key, value]) => {
            let displayValue = value;

            if (
                typeof value === "object" &&
                value !== null
            ) {
                displayValue = `
                    <pre class="json-view">${
                        escapeHtml(
                            JSON.stringify(
                                value,
                                null,
                                2
                            )
                        )
                    }</pre>
                `;
            } else {
                displayValue = escapeHtml(
                    valueOrDash(value)
                );
            }

            return `
                <tr>
                    <th>${escapeHtml(key)}</th>
                    <td>${displayValue}</td>
                </tr>
            `;
        }
    ).join("");

    return `
        <table class="data-table">
            <tbody>
                ${rows}
            </tbody>
        </table>
    `;
}




/* ============================================================
   DocSleuth V5 — Human-first forensic presentation
   ============================================================ */

function firstRealValue(...values) {
    for (const value of values) {
        if (
            value !== null &&
            value !== undefined &&
            value !== "" &&
            value !== "Not declared" &&
            value !== "Not identified"
        ) {
            if (Array.isArray(value)) {
                const first = value.find(
                    item =>
                        item !== null &&
                        item !== undefined &&
                        String(item).trim() !== ""
                );

                if (first !== undefined) {
                    return first;
                }

                continue;
            }

            return value;
        }
    }

    return null;
}


function metadataLookup(
    analysis,
    ...names
) {
    const metadata =
        analysis?.metadata || {};

    const raw =
        analysis?.raw_metadata || {};

    for (const name of names) {
        const variants = [
            name,
            name.toLowerCase(),
            name.toUpperCase()
        ];

        for (const variant of variants) {
            const standard =
                metadata[variant];

            if (
                standard !== null &&
                standard !== undefined &&
                String(standard).trim() !== ""
            ) {
                return standard;
            }

            const rawValue =
                raw[variant];

            if (Array.isArray(rawValue)) {
                const first = rawValue.find(
                    value =>
                        value !== null &&
                        value !== undefined &&
                        String(value).trim() !== ""
                );

                if (first !== undefined) {
                    return first;
                }
            } else if (
                rawValue !== null &&
                rawValue !== undefined &&
                String(rawValue).trim() !== ""
            ) {
                return rawValue;
            }
        }
    }

    return null;
}


function metadataTableV5(metadata) {
    if (
        !metadata ||
        typeof metadata !== "object" ||
        Object.keys(metadata).length === 0
    ) {
        return `
            <div class="empty-state">
                No metadata available.
            </div>
        `;
    }

    const dateFields = new Set([
        "creationdate",
        "moddate",
        "created",
        "modified",
        "creation_date",
        "modification_date"
    ]);

    const rows = Object.entries(
        metadata
    ).map(([key, originalValue]) => {
        const normalizedKey =
            String(key).toLowerCase();

        const values =
            Array.isArray(originalValue)
                ? originalValue
                : [originalValue];

        const cleanedValues =
            values.filter(
                value =>
                    value !== null &&
                    value !== undefined &&
                    String(value).trim() !== ""
            );

        if (!cleanedValues.length) {
            return `
                <tr>
                    <td>
                        ${escapeHtml(key)}
                    </td>

                    <td>
                        <span class="metadata-empty">
                            Not declared
                        </span>
                    </td>
                </tr>
            `;
        }

        if (
            dateFields.has(
                normalizedKey
            )
        ) {
            const raw =
                cleanedValues[0];

            const formatted =
                humanPdfDate(raw);

            return `
                <tr>
                    <td>
                        ${escapeHtml(key)}
                    </td>

                    <td>
                        <div class="metadata-date-human">
                            ${escapeHtml(
                                formatted || raw
                            )}
                        </div>

                        <div class="metadata-date-raw">
                            Raw PDF value:
                            ${escapeHtml(raw)}
                        </div>
                    </td>
                </tr>
            `;
        }

        const display =
            Array.isArray(originalValue)
                ? cleanedValues.join(", ")
                : cleanedValues[0];

        return `
            <tr>
                <td>
                    ${escapeHtml(key)}
                </td>

                <td class="metadata-value-wrap">
                    ${escapeHtml(display)}
                </td>
            </tr>
        `;
    }).join("");

    return `
        <table class="data-table metadata-v5-table">
            <tbody>
                ${rows}
            </tbody>
        </table>
    `;
}



function humanPdfDate(value) {
    if (!value) {
        return null;
    }

    return formatPdfDate(
        Array.isArray(value)
            ? value[0]
            : value
    );
}


function statusCard(
    label,
    value,
    note = ""
) {
    return `
        <div class="intel-card">
            <div class="intel-label">
                ${escapeHtml(label)}
            </div>

            <div class="intel-value">
                ${escapeHtml(
                    value ?? "Not found"
                )}
            </div>

            ${
                note
                    ? `
                        <div class="intel-note">
                            ${escapeHtml(note)}
                        </div>
                    `
                    : ""
            }
        </div>
    `;
}


function simpleMetric(
    label,
    value,
    note = ""
) {
    return `
        <div class="v5-metric">
            <div class="v5-metric-label">
                ${escapeHtml(label)}
            </div>

            <div class="v5-metric-value">
                ${escapeHtml(value)}
            </div>

            ${
                note
                    ? `
                        <div class="v5-metric-note">
                            ${escapeHtml(note)}
                        </div>
                    `
                    : ""
            }
        </div>
    `;
}


function friendlyObjectName(type, subtype) {
    const key = String(
        subtype || type || ""
    ).toLowerCase();

    const names = {
        page: "Page",
        pages: "Page collection",
        image: "Image",
        font: "Font",
        xobject: "Page resource",
        annot: "Annotation",
        action: "Action",
        catalog: "Document catalog",
        metadata: "Metadata",
        filespec: "Attachment reference",
        embeddedfile: "Embedded file",
        sig: "Digital signature",
        acroform: "Form",
        objstm: "Object stream"
    };

    return names[key] || (
        type && type !== "Unknown"
            ? type
            : "Other PDF object"
    );
}


function summarizeObjects(objects) {
    const summary = {
        images: 0,
        fonts: 0,
        pages: 0,
        annotations: 0,
        signatures: 0,
        actions: 0,
        streams: 0,
        other: 0
    };

    for (const object of objects || []) {
        const type = String(
            object.type || ""
        ).toLowerCase();

        const subtype = String(
            object.subtype || ""
        ).toLowerCase();

        if (subtype === "image") {
            summary.images += 1;
        } else if (
            type === "font" ||
            subtype === "font"
        ) {
            summary.fonts += 1;
        } else if (type === "page") {
            summary.pages += 1;
        } else if (
            type === "annot" ||
            subtype === "annot"
        ) {
            summary.annotations += 1;
        } else if (
            object.has_signature ||
            type === "sig"
        ) {
            summary.signatures += 1;
        } else if (
            object.has_javascript ||
            object.has_uri ||
            type === "action"
        ) {
            summary.actions += 1;
        } else {
            summary.other += 1;
        }

        if (object.has_stream) {
            summary.streams += 1;
        }
    }

    return summary;
}


function v5Section(
    eyebrow,
    title,
    description,
    body
) {
    return `
        <section class="v5-section">
            <div class="v5-section-head">
                ${
                    eyebrow
                        ? `
                            <div class="v5-eyebrow">
                                ${escapeHtml(eyebrow)}
                            </div>
                        `
                        : ""
                }

                <h3>${escapeHtml(title)}</h3>

                ${
                    description
                        ? `
                            <p>
                                ${escapeHtml(description)}
                            </p>
                        `
                        : ""
                }
            </div>

            ${body}
        </section>
    `;
}


function calculateAssessment(data) {
    const analysis = data.analysis || {};
    const indicators = analysis.indicators || {};
    const findings = data.findings || [];

    const reasons = [];

    if (analysis.encrypted === true) {
        reasons.push(
            "The document is encrypted or protected."
        );
    }

    if (
        getIndicatorCount(
            indicators,
            "javascript"
        ) > 0
    ) {
        reasons.push(
            "JavaScript-related PDF structures were detected."
        );
    }

    if (
        getIndicatorCount(
            indicators,
            "open_action"
        ) > 0
    ) {
        reasons.push(
            "An OpenAction structure was detected."
        );
    }

    if (
        getIndicatorCount(
            indicators,
            "launch_action"
        ) > 0
    ) {
        reasons.push(
            "A Launch action structure was detected."
        );
    }

    if (
        getIndicatorCount(
            indicators,
            "embedded_file"
        ) > 0
    ) {
        reasons.push(
            "Embedded-file structures were detected."
        );
    }

    const updates =
        analysis.incremental_updates
            ?.possible_incremental_updates || 0;

    if (updates > 0) {
        reasons.push(
            `${updates} possible incremental update(s) detected.`
        );
    }

    const reviewFindings = findings.filter(
        (finding) =>
            finding.severity === "review"
    );

    if (reviewFindings.length > 0) {
        reasons.push(
            `${reviewFindings.length} forensic finding(s) require review.`
        );
    }

    if (reasons.length > 0) {
        return {
            label: "REVIEW RECOMMENDED",
            className: "warning",
            reasons
        };
    }

    return {
        label: "NO IMMEDIATE FLAGS",
        className: "good",
        reasons: [
            "No immediate review indicators were identified by the current analysis."
        ]
    };
}


function renderSummary(data) {
    const identity = data.identity || {};
    const analysis = data.analysis || {};
    const security = data.security || {};
    const assessment = calculateAssessment(data);

    let protection = "Not detected";

    if (
        security.opening_password === "REQUIRED"
    ) {
        protection = "Password required";
    } else if (
        security.encrypted === true ||
        analysis.encrypted === true
    ) {
        protection = "Encrypted";
    }

    const cards = [
        {
            label: "Document Type",
            value: (
                identity.detected_type ||
                "unknown"
            ).toUpperCase(),
            className: ""
        },
        {
            label: "File Size",
            value: formatBytes(
                identity.size_bytes
            ),
            className: ""
        },
        {
            label: "Protection",
            value: protection,
            className:
                protection === "Not detected"
                    ? "good"
                    : "warning"
        },
        {
            label: "Assessment",
            value: assessment.label,
            className:
                assessment.className
        }
    ];

    summaryCards.innerHTML =
        cards.map(
            (card) => `
                <div class="summary-card">
                    <div class="summary-label">
                        ${escapeHtml(card.label)}
                    </div>

                    <div
                        class="
                            summary-value
                            ${card.className}
                        "
                    >
                        ${escapeHtml(card.value)}
                    </div>
                </div>
            `
        ).join("");
}




function forensicMetric(
    label,
    value,
    detail = ""
) {
    return `
        <div class="forensic-metric">
            <div class="forensic-metric-label">
                ${escapeHtml(label)}
            </div>

            <div class="forensic-metric-value">
                ${escapeHtml(
                    valueOrDash(value)
                )}
            </div>

            ${
                detail
                    ? `
                        <div class="forensic-metric-detail">
                            ${escapeHtml(detail)}
                        </div>
                    `
                    : ""
            }
        </div>
    `;
}


function renderFinding(finding) {
    const type =
        finding.type || "FACT";

    const severity =
        finding.severity || "info";

    return `
        <article
            class="
                finding-card
                finding-${escapeHtml(
                    severity
                )}
            "
        >
            <div class="finding-top">
                <span
                    class="
                        finding-type
                        finding-type-${escapeHtml(
                            type.toLowerCase()
                        )}
                    "
                >
                    ${escapeHtml(type)}
                </span>

                <span class="finding-severity">
                    ${escapeHtml(
                        severity.toUpperCase()
                    )}
                </span>
            </div>

            <h4>
                ${escapeHtml(
                    finding.title ||
                    "Forensic finding"
                )}
            </h4>

            <p>
                ${escapeHtml(
                    finding.detail || ""
                )}
            </p>
        </article>
    `;
}


function renderOverview(data) {
    const identity = data.identity || {};
    const analysis = data.analysis || {};
    const hashes = data.hashes || {};
    const security = data.security || {};
    const indicators =
        analysis.indicators || {};
    const signatures =
        analysis.signatures || {};
    const updates =
        analysis.incremental_updates || {};
    const assessment =
        calculateAssessment(data);

    const passwordState =
        security.opening_password ||
        (
            analysis.encrypted
                ? "UNKNOWN"
                : "NOT REQUIRED"
        );

    const encrypted =
        security.encrypted === true ||
        analysis.encrypted === true;

    const signatureDetected =
        Number(
            signatures.byte_range_count || 0
        ) > 0;

    const activeCount = [
        "javascript",
        "open_action",
        "launch_action",
        "embedded_file",
        "submit_form",
        "rich_media"
    ].reduce(
        (total, key) =>
            total +
            getIndicatorCount(
                indicators,
                key
            ),
        0
    );

    const observations = [];

    if (passwordState === "REQUIRED") {
        observations.push({
            title: "Opening password required",
            detail:
                "The PDF is encrypted and cannot be fully inspected without its opening password.",
            state: "warning"
        });
    } else if (encrypted) {
        observations.push({
            title: "PDF encryption detected",
            detail:
                "The document contains PDF encryption or protection settings.",
            state: "warning"
        });
    } else {
        observations.push({
            title: "No PDF encryption detected",
            detail:
                "The parser did not identify PDF encryption.",
            state: "good"
        });
    }

    if (signatureDetected) {
        observations.push({
            title: "Digital signature structure detected",
            detail:
                "ByteRange evidence exists. Cryptographic signature validation is not yet performed.",
            state: "info"
        });
    }

    if (activeCount > 0) {
        observations.push({
            title: "Active-content structures require review",
            detail:
                `${activeCount} active or embedded structure occurrence(s) were identified.`,
            state: "warning"
        });
    } else {
        observations.push({
            title: "No immediate active-content indicators",
            detail:
                "No JavaScript, launch, embedded-file or similar indicator was reported by the current scan.",
            state: "good"
        });
    }

    const revisionCount =
        Number(
            updates.possible_incremental_updates ||
            0
        );

    if (revisionCount > 0) {
        observations.push({
            title: "Possible document revisions",
            detail:
                `${revisionCount} possible incremental update(s) were identified. Review History for context.`,
            state: "info"
        });
    }

    const observationHtml =
        observations
            .slice(0, 4)
            .map(
                (item) => `
                    <article
                        class="
                            intelligence-observation
                            ${escapeHtml(item.state)}
                        "
                    >
                        <div class="observation-marker"></div>

                        <div>
                            <strong>
                                ${escapeHtml(item.title)}
                            </strong>

                            <p>
                                ${escapeHtml(item.detail)}
                            </p>
                        </div>
                    </article>
                `
            )
            .join("");

    document.getElementById(
        "tab-overview"
    ).innerHTML = `
        <div class="overview-dashboard">

            <section
                class="
                    assessment-panel
                    executive-assessment
                "
            >
                <div>
                    <div class="overview-kicker">
                        FORENSIC ASSESSMENT
                    </div>

                    <div
                        class="
                            assessment-status
                            ${assessment.className}
                        "
                    >
                        ${escapeHtml(
                            assessment.label
                        )}
                    </div>
                </div>

                <div class="assessment-copy">
                    <p>
                        A concise assessment of the
                        evidence currently available
                        to DocSleuth.
                    </p>

                    <p class="assessment-note">
                        Absence of a detected artifact
                        does not prove that the artifact
                        never existed.
                    </p>
                </div>
            </section>


            <section class="overview-section">

                <div class="overview-section-header">
                    <div>
                        <div class="overview-kicker">
                            CASE IDENTITY
                        </div>

                        <h3>
                            Document at a Glance
                        </h3>
                    </div>
                </div>

                <div class="forensic-grid">
                    ${forensicMetric(
                        "Format",
                        (
                            identity.detected_type ||
                            "unknown"
                        ).toUpperCase()
                    )}

                    ${forensicMetric(
                        "File Size",
                        formatBytes(
                            identity.size_bytes
                        )
                    )}

                    ${forensicMetric(
                        "PDF Version",
                        analysis.version
                            ? `PDF ${analysis.version}`
                            : "Unknown"
                    )}

                    ${forensicMetric(
                        "SHA-256",
                        shortHash(
                            hashes.sha256
                        ),
                        "Primary evidence fingerprint"
                    )}
                </div>

            </section>


            <section class="overview-section">

                <div class="overview-section-header">
                    <div>
                        <div class="overview-kicker">
                            ANALYSIS COVERAGE
                        </div>

                        <h3>
                            What DocSleuth Could Inspect
                        </h3>
                    </div>
                </div>

                <div class="coverage-grid">

                    <div class="coverage-item complete">
                        <span>Identity</span>
                        <strong>INSPECTED</strong>
                    </div>

                    <div
                        class="
                            coverage-item
                            ${
                                passwordState === "REQUIRED"
                                    ? "limited"
                                    : "complete"
                            }
                        "
                    >
                        <span>Metadata</span>
                        <strong>
                            ${
                                passwordState === "REQUIRED"
                                    ? "LIMITED"
                                    : "INSPECTED"
                            }
                        </strong>
                    </div>

                    <div
                        class="
                            coverage-item
                            ${
                                passwordState === "REQUIRED"
                                    ? "limited"
                                    : "complete"
                            }
                        "
                    >
                        <span>Structure</span>
                        <strong>
                            ${
                                passwordState === "REQUIRED"
                                    ? "LIMITED"
                                    : "INSPECTED"
                            }
                        </strong>
                    </div>

                    <div
                        class="
                            coverage-item
                            ${
                                passwordState === "REQUIRED"
                                    ? "limited"
                                    : "complete"
                            }
                        "
                    >
                        <span>Content</span>
                        <strong>
                            ${
                                passwordState === "REQUIRED"
                                    ? "LOCKED"
                                    : "INSPECTED"
                            }
                        </strong>
                    </div>

                    <div class="coverage-item complete">
                        <span>Raw Evidence</span>
                        <strong>INSPECTED</strong>
                    </div>

                </div>

            </section>


            <section class="overview-section">

                <div class="overview-section-header">
                    <div>
                        <div class="overview-kicker">
                            KEY OBSERVATIONS
                        </div>

                        <h3>
                            What Deserves Attention
                        </h3>
                    </div>
                </div>

                <div class="observation-list">
                    ${observationHtml}
                </div>

            </section>


            <section class="overview-section">

                <div class="overview-section-header">
                    <div>
                        <div class="overview-kicker">
                            INVESTIGATE
                        </div>

                        <h3>
                            Continue the Examination
                        </h3>
                    </div>
                </div>

                <div class="question-grid">

                    <button
                        class="question-card"
                        data-target-tab="metadata"
                        type="button"
                    >
                        <strong>
                            Who created this document?
                        </strong>

                        <span>
                            Examine authorship,
                            software and metadata traces.
                        </span>
                    </button>

                    <button
                        class="question-card"
                        data-target-tab="security"
                        type="button"
                    >
                        <strong>
                            Is the document protected?
                        </strong>

                        <span>
                            Review encryption,
                            password and active content.
                        </span>
                    </button>

                    <button
                        class="question-card"
                        data-target-tab="history"
                        type="button"
                    >
                        <strong>
                            Was the document modified?
                        </strong>

                        <span>
                            Examine timestamps,
                            revisions and update evidence.
                        </span>
                    </button>

                    <button
                        class="question-card"
                        data-target-tab="hex"
                        type="button"
                    >
                        <strong>
                            Show the raw evidence
                        </strong>

                        <span>
                            Inspect the underlying
                            document bytes directly.
                        </span>
                    </button>

                </div>

            </section>

        </div>
    `;

    document
        .querySelectorAll(
            ".question-card"
        )
        .forEach(
            (button) => {
                button.addEventListener(
                    "click",
                    () => activateTab(
                        button.dataset.targetTab
                    )
                );
            }
        );
}





function renderHashes(data) {
    const hashes = data.hashes || {};

    const rows = Object.entries(hashes)
        .map(
            ([algorithm, hash]) => `
                <tr>
                    <th>
                        ${escapeHtml(
                            algorithm.toUpperCase()
                        )}
                    </th>

                    <td class="hash-value">
                        ${escapeHtml(hash)}
                    </td>
                </tr>
            `
        )
        .join("");

    document.getElementById(
        "tab-hashes"
    ).innerHTML = `
        <h3 class="section-title">
            Cryptographic Fingerprints
        </h3>

        <p class="forensic-metric-detail">
            Hashes identify the exact byte-level
            state of this evidence file.
        </p>

        <table class="data-table">
            <tbody>
                ${rows}
            </tbody>
        </table>
    `;
}



function renderMetadata(data) {
    const analysis =
        data.analysis || {};

    const intelligence =
        data.intelligence || {};

    const creation =
        data.creation_intelligence || {};

    const deep =
        data.deep_metadata || {};

    const declared =
        creation.declared ||
        intelligence.declared ||
        {};

    const title = firstRealValue(
        declared?.title?.value,
        metadataLookup(
            analysis,
            "Title"
        )
    );

    const author = firstRealValue(
        declared?.author?.value,
        metadataLookup(
            analysis,
            "Author"
        )
    );

    const subject = firstRealValue(
        declared?.subject?.value,
        metadataLookup(
            analysis,
            "Subject"
        )
    );

    const language = firstRealValue(
        declared?.language?.value,
        metadataLookup(
            analysis,
            "Language",
            "Lang"
        )
    );

    const rawCreated = firstRealValue(
        creation?.timestamps?.created,
        intelligence?.timestamps?.created,
        metadataLookup(
            analysis,
            "CreationDate"
        )
    );

    const rawModified = firstRealValue(
        creation?.timestamps?.modified,
        intelligence?.timestamps?.modified,
        metadataLookup(
            analysis,
            "ModDate"
        )
    );

    const creator = firstRealValue(
        creation.raw_creator,
        intelligence.raw_creator,
        metadataLookup(
            analysis,
            "Creator"
        )
    );

    const producer = firstRealValue(
        creation.raw_producer,
        intelligence.raw_producer,
        metadataLookup(
            analysis,
            "Producer"
        )
    );

    const creatorInfo =
        creation.creator_interpretation ||
        intelligence.creator_interpretation ||
        {};

    const producerInfo =
        creation.producer_interpretation ||
        intelligence.producer_interpretation ||
        {};

    const gps =
        deep?.privacy
            ?.gps_coordinates || {};

    const emails =
        deep?.privacy
            ?.email_addresses || {};

    const paths =
        deep?.privacy
            ?.local_file_paths || {};

    const embedded =
        deep?.embedded_images || {};

    const xmp =
        analysis.xmp || {};

    const creationEnvironment =
        firstRealValue(
            creation.likely_environment,
            intelligence.likely_environment
        );

    const identityHtml = `
        <div class="v5-grid four">
            ${statusCard(
                "Title",
                title || "Not declared",
                title
                    ? "Declared by document metadata"
                    : "No title was declared in inspected metadata"
            )}

            ${statusCard(
                "Author",
                author || "Not declared",
                author
                    ? "Declared author"
                    : "No individual author was declared"
            )}

            ${statusCard(
                "Subject",
                subject || "Not declared",
                subject
                    ? "Declared subject"
                    : "No subject was declared"
            )}

            ${statusCard(
                "Language",
                language || "Not declared",
                language
                    ? "Declared document language"
                    : "No language value was declared"
            )}
        </div>
    `;

    const timelineHtml = `
        <div class="v5-grid two">
            ${statusCard(
                "Created",
                rawCreated
                    ? humanPdfDate(rawCreated)
                    : "Not declared",
                rawCreated
                    ? `Raw: ${rawCreated}`
                    : "No creation timestamp found in inspected metadata"
            )}

            ${statusCard(
                "Modified",
                rawModified
                    ? humanPdfDate(rawModified)
                    : "Not declared",
                rawModified
                    ? `Raw: ${rawModified}`
                    : "No modification timestamp found in inspected metadata"
            )}
        </div>
    `;

    const environmentHtml = `
        <div class="v5-grid three">
            ${statusCard(
                "Creation environment",
                creationEnvironment ||
                    "Not reliably identified",
                creationEnvironment
                    ? "Forensic inference from software traces"
                    : "Insufficient evidence for a reliable inference"
            )}

            ${statusCard(
                "Application / Creator",
                creatorInfo.browser_family ||
                    creator ||
                    "Not identified",
                creatorInfo.browser_version
                    ? `Version ${creatorInfo.browser_version}`
                    : creator
                        ? "Raw creator trace preserved"
                        : ""
            )}

            ${statusCard(
                "PDF engine / Producer",
                producerInfo.engine ||
                    producer ||
                    "Not identified",
                producerInfo.engine_version
                    ? `Build ${producerInfo.engine_version}`
                    : producer
                        ? "Producer trace found in metadata"
                        : ""
            )}

            ${statusCard(
                "Operating system",
                creatorInfo.operating_system ||
                    "Not identified",
                creatorInfo.operating_system
                    ? "Inferred from creator trace"
                    : ""
            )}

            ${statusCard(
                "Architecture",
                creatorInfo.architecture ||
                    "Not identified",
                creatorInfo.architecture
                    ? "Inferred from creator trace"
                    : ""
            )}

            ${statusCard(
                "Rendering engine",
                creatorInfo.rendering_family ||
                    producerInfo.family ||
                    "Not identified"
            )}
        </div>
    `;

    const privacyHtml = `
        <div class="v5-grid four">
            ${statusCard(
                "GPS coordinates",
                gps.status === "FOUND"
                    ? `${gps.count || 0} record(s)`
                    : gps.status ||
                        "Not inspected",
                gps.status === "FOUND"
                    ? "Location metadata exists in embedded image evidence"
                    : "No GPS result should be interpreted only within current inspection coverage"
            )}

            ${statusCard(
                "Embedded image EXIF",
                embedded.status === "INSPECTED"
                    ? `${embedded.images_with_exif || 0} image(s)`
                    : "Not inspected",
                embedded.images_found !== undefined
                    ? `${embedded.images_found} embedded image(s) discovered`
                    : ""
            )}

            ${statusCard(
                "Email addresses",
                emails.status === "FOUND"
                    ? `${emails.count || 0} found`
                    : emails.status ||
                        "Not inspected",
                emails.status === "FOUND"
                    ? "Potential privacy trace in document bytes"
                    : ""
            )}

            ${statusCard(
                "Local file paths",
                paths.status === "FOUND"
                    ? `${paths.count || 0} found`
                    : paths.status ||
                        "Not inspected",
                paths.status === "FOUND"
                    ? "Potential workstation or workflow trace"
                    : ""
            )}
        </div>

        ${
            gps.values?.length
                ? `
                    <details class="advanced-box">
                        <summary>
                            GPS evidence
                        </summary>

                        <pre class="json-view">${escapeHtml(
                            JSON.stringify(
                                gps.values,
                                null,
                                2
                            )
                        )}</pre>
                    </details>
                `
                : ""
        }
    `;

    const deepHtml = `
        <div class="v5-grid three">
            ${statusCard(
                "PDF Info Dictionary",
                Object.keys(
                    analysis.metadata || {}
                ).length ||
                Object.keys(
                    analysis.raw_metadata || {}
                ).length
                    ? "Present"
                    : "Not found"
            )}

            ${statusCard(
                "XMP metadata",
                xmp.present
                    ? "Present"
                    : "Not found",
                xmp.present
                    ? `${xmp.length || 0} bytes detected`
                    : "No XMP packet identified by current parser"
            )}

            ${statusCard(
                "Embedded image metadata",
                embedded.status ||
                    "Not inspected",
                embedded.status === "INSPECTED"
                    ? `${embedded.images_inspected || 0} image(s) inspected`
                    : ""
            )}
        </div>

        <details class="advanced-box">
            <summary>
                Advanced metadata evidence
            </summary>

            <div class="advanced-content">
                <h4>Parsed metadata</h4>
                ${metadataTableV5(
                    analysis.metadata || {}
                )}

                <h4>Raw metadata</h4>
                ${metadataTableV5(
                    analysis.raw_metadata || {}
                )}

                ${
                    xmp.present
                        ? `
                            <h4>XMP preview</h4>
                            <pre class="json-view">${escapeHtml(
                                xmp.preview || ""
                            )}</pre>
                        `
                        : ""
                }
            </div>
        </details>
    `;

    document.getElementById("tab-metadata").innerHTML = `
        <div class="v5-page">
            <div class="v5-page-header">
                <div class="v5-eyebrow">
                    METADATA INTELLIGENCE
                </div>

                <h2>
                    Document Identity & Metadata
                </h2>

                <p>
                    Declared metadata is separated from forensic
                    interpretations and deeper privacy traces.
                </p>
            </div>

            ${v5Section(
                "",
                "Document Identity",
                "Information explicitly declared by the document.",
                identityHtml
            )}

            ${v5Section(
                "",
                "Creation & Modification",
                "Timestamps reported by document metadata.",
                timelineHtml
            )}

            ${v5Section(
                "",
                "Creation Environment",
                "Software traces can describe the generation workflow without identifying the human author.",
                environmentHtml
            )}

            ${v5Section(
                "",
                "Location & Privacy",
                "Potential location and workstation traces discovered during deeper inspection.",
                privacyHtml
            )}

            ${v5Section(
                "",
                "Deep Metadata",
                "Additional metadata sources inspected by DocSleuth.",
                deepHtml
            )}
        </div>
    `;
}





function renderAuthenticity(data) {
    const panel =
        document.getElementById(
            "tab-authenticity"
        );

    if (!panel) {
        return;
    }

    const auth = data.authenticity || {};
    const assessment =
        auth.assessment || {};
    const counts =
        assessment.counts || {};
    const fingerprint =
        auth.fingerprint || {};
    const credentials =
        auth.content_credentials || {};
    const signature =
        auth.signature || {};
    const revision =
        auth.revision || {};
    const observations =
        auth.observations || [];
    const timeline =
        auth.timeline || [];
    const limitations =
        auth.limitations || [];

    const safe = (value) => {
        if (
            value === null ||
            value === undefined ||
            value === ""
        ) {
            return "Not identified";
        }

        return escapeHtml(
            String(value)
        );
    };

    const statusClass = (status) => {
        return String(
            status || "UNKNOWN"
        )
            .toLowerCase()
            .replace(/\s+/g, "-");
    };

    const rows = [
        [
            "Generation family",
            fingerprint.generation_family
        ],
        [
            "Browser trace",
            fingerprint.browser
        ],
        [
            "Operating system",
            fingerprint.operating_system
        ],
        [
            "Architecture",
            fingerprint.architecture
        ],
        [
            "Rendering engine",
            fingerprint.rendering_engine
        ],
        [
            "PDF engine",
            fingerprint.pdf_engine
        ],
        [
            "Raw Creator",
            fingerprint.raw_creator
        ],
        [
            "Raw Producer",
            fingerprint.raw_producer
        ]
    ];

    panel.innerHTML = `
        <div class="section-heading">
            <div>
                <span class="eyebrow">
                    AUTHENTICITY & PROVENANCE
                </span>
                <h3>
                    Evidence Correlation
                </h3>
                <p>
                    Correlates provenance,
                    creation, revision and
                    signature evidence without
                    declaring a document authentic
                    or fake.
                </p>
            </div>
        </div>

        <div class="auth-assessment">
            <span class="auth-label">
                FORENSIC ASSESSMENT
            </span>

            <strong>
                ${safe(
                    assessment.status ||
                    "UNKNOWN"
                )}
            </strong>

            <p>
                ${safe(
                    assessment.statement ||
                    "No assessment available."
                )}
            </p>
        </div>

        <div class="auth-grid">
            <div class="auth-metric">
                <span>Consistent</span>
                <strong>
                    ${Number(
                        counts.consistent || 0
                    )}
                </strong>
            </div>

            <div class="auth-metric">
                <span>Review</span>
                <strong>
                    ${Number(
                        counts.review || 0
                    )}
                </strong>
            </div>

            <div class="auth-metric">
                <span>Inconsistent</span>
                <strong>
                    ${Number(
                        counts.inconsistent || 0
                    )}
                </strong>
            </div>

            <div class="auth-metric">
                <span>Unknown</span>
                <strong>
                    ${Number(
                        counts.unknown || 0
                    )}
                </strong>
            </div>
        </div>

        <section class="auth-section">
            <h4>
                Content Credentials
            </h4>

            <div class="auth-card">
                <div class="auth-table">
                    <div class="auth-row">
                        <span>
                            C2PA evidence
                        </span>
                        <strong>
                            ${safe(
                                credentials.status
                            )}
                        </strong>
                    </div>

                    <div class="auth-row">
                        <span>
                            Provenance chain
                        </span>
                        <strong>
                            ${safe(
                                credentials
                                    .provenance_chain
                            )}
                        </strong>
                    </div>

                    <div class="auth-row">
                        <span>
                            AI declaration
                        </span>
                        <strong>
                            ${safe(
                                credentials
                                    .ai_declaration
                            )}
                        </strong>
                    </div>

                    <div class="auth-row">
                        <span>
                            Credential validation
                        </span>
                        <strong>
                            ${safe(
                                credentials
                                    .validation_status
                            )}
                        </strong>
                    </div>
                </div>

                <p style="margin-top:14px">
                    ${safe(
                        credentials.explanation
                    )}
                </p>
            </div>
        </section>

        <section class="auth-section">
            <h4>
                Document Fingerprint
            </h4>

            <div class="auth-card auth-table">
                ${rows.map(
                    ([label, value]) => `
                        <div class="auth-row">
                            <span>
                                ${escapeHtml(label)}
                            </span>
                            <strong>
                                ${safe(value)}
                            </strong>
                        </div>
                    `
                ).join("")}
            </div>
        </section>

        <section class="auth-section">
            <h4>
                Evidence Correlation
            </h4>

            <div class="auth-card">
                ${
                    observations.length
                        ? observations.map(
                            (item) => `
                                <div
                                    class="
                                        auth-observation
                                    "
                                >
                                    <div>
                                        <span
                                            class="
                                                auth-status
                                                ${statusClass(
                                                    item.status
                                                )}
                                            "
                                        >
                                            ${safe(
                                                item.status
                                            )}
                                        </span>
                                    </div>

                                    <div>
                                        <strong>
                                            ${safe(
                                                item.title
                                            )}
                                        </strong>

                                        <p>
                                            ${safe(
                                                item.detail
                                            )}
                                        </p>

                                        <span
                                            class="
                                                auth-basis
                                            "
                                        >
                                            Basis:
                                            ${safe(
                                                item.basis
                                            )}
                                        </span>
                                    </div>
                                </div>
                            `
                        ).join("")
                        : `
                            <p>
                                No correlation
                                observations
                                available.
                            </p>
                        `
                }
            </div>
        </section>

        <section class="auth-section">
            <h4>
                Provenance Timeline
            </h4>

            <div class="auth-card">
                <div class="auth-timeline">
                    ${
                        timeline.length
                            ? timeline.map(
                                (item) => `
                                    <div
                                        class="
                                            auth-timeline-item
                                        "
                                    >
                                        <strong>
                                            ${safe(
                                                item.stage
                                            )}
                                        </strong>
                                        <span>
                                            ${safe(
                                                item.detail
                                            )}
                                        </span>
                                    </div>
                                `
                            ).join("")
                            : `
                                <div
                                    class="
                                        auth-timeline-item
                                    "
                                >
                                    <strong>
                                        Current document
                                    </strong>
                                    <span>
                                        No earlier state
                                        was identified.
                                    </span>
                                </div>
                            `
                    }
                </div>
            </div>
        </section>

        <section class="auth-section">
            <h4>
                Signature Provenance
            </h4>

            <div class="auth-card auth-table">
                <div class="auth-row">
                    <span>
                        ByteRange structures
                    </span>
                    <strong>
                        ${Number(
                            signature
                                .structures_detected
                            || 0
                        )}
                    </strong>
                </div>

                <div class="auth-row">
                    <span>
                        Cryptographic validation
                    </span>
                    <strong>
                        ${safe(
                            signature
                                .validation_status
                        )}
                    </strong>
                </div>

                <div class="auth-row">
                    <span>
                        Possible incremental updates
                    </span>
                    <strong>
                        ${Number(
                            revision
                                .possible_incremental_updates
                            || 0
                        )}
                    </strong>
                </div>
            </div>
        </section>

        <section class="auth-section">
            <h4>
                Forensic Limitations
            </h4>

            <div class="auth-card">
                <ul class="auth-limitations">
                    ${limitations.map(
                        (item) => `
                            <li>
                                ${safe(item)}
                            </li>
                        `
                    ).join("")}
                </ul>
            </div>
        </section>
    `;
}

function renderSecurity(data) {
    const analysis = data.analysis || {};
    const security = data.security || {};
    const indicators =
        analysis.indicators || {};
    const signatures =
        analysis.signatures || {};

    const encrypted =
        security.encrypted === true ||
        analysis.encrypted === true;

    const passwordState =
        security.opening_password ||
        (
            encrypted
                ? "UNKNOWN"
                : "NOT REQUIRED"
        );

    const inspection =
        security.inspection ||
        security.inspection_status ||
        (
            passwordState === "REQUIRED"
                ? "PASSWORD REQUIRED"
                : "AVAILABLE"
        );

    const permissions =
        security.permissions || {};

    const encryption =
        security.encryption || {};

    const documentAccess =
        security.document_access || {};

    const accessStatus =
        documentAccess.status ||
        (
            encrypted
                ? "UNKNOWN"
                : "FULL ACCESS"
        );

    const accessEquivalent =
        documentAccess.equivalent ||
        (
            encrypted
                ? "UNKNOWN"
                : "RW"
        );

    const accessReason =
        documentAccess.reason ||
        (
            encrypted
                ? (
                    "Document-level editing "
                    + "permissions could not be "
                    + "fully determined."
                )
                : (
                    "No standard PDF encryption "
                    + "restrictions were detected."
                )
        );

    const accessClass =
        accessEquivalent === "RW"
            ? "rw"
            : accessEquivalent === "RO"
                ? "ro"
                : "unknown";

    const active = Object.entries(
        indicators
    ).filter(
        ([, count]) =>
            Number(count) > 0
    );

    const activeHtml =
        active.length
            ? active.map(
                ([name, count]) => `
                    <div class="security-row">
                        <div>
                            <strong>
                                ${escapeHtml(name)}
                            </strong>

                            <span>
                                Structural occurrence
                            </span>
                        </div>

                        <div class="security-value warning">
                            ${escapeHtml(count)}
                        </div>
                    </div>
                `
            ).join("")
            : `
                <div class="security-clear">
                    No active-content structural
                    indicators were reported.
                </div>
            `;

    const signatureCount =
        Number(
            signatures.byte_range_count || 0
        );

    let passwordClass = "good";

    if (passwordState === "REQUIRED") {
        passwordClass = "danger";
    } else if (passwordState === "UNKNOWN") {
        passwordClass = "warning";
    }

    document.getElementById(
        "tab-security"
    ).innerHTML = `
        <div class="intelligence-header">
            <div>
                <div class="overview-kicker">
                    DOCUMENT SECURITY
                </div>

                <h3 class="section-title">
                    Protection & Active Content
                </h3>

                <p>
                    Distinguishes encryption,
                    opening-password protection,
                    permissions and active structures.
                </p>
            </div>
        </div>


        <section class="intelligence-section">
            <h4>
                Document Access
            </h4>

            <div class="document-access-card ${accessClass}">
                <div class="document-access-info">
                    <span class="document-access-label">
                        EDITING ACCESS
                    </span>

                    <strong class="document-access-status">
                        ${escapeHtml(accessStatus)}
                    </strong>

                    <p>
                        ${escapeHtml(accessReason)}
                    </p>
                </div>

                <div class="document-access-mode">
                    <span>
                        PDF ACCESS
                    </span>

                    <strong>
                        ${escapeHtml(accessEquivalent)}
                    </strong>

                    <small>
                        Document-level
                    </small>
                </div>
            </div>

            <div class="document-access-note">
                ${
                    accessEquivalent === "RW"
                        ? `
                            <strong>
                                RW — Read / Write equivalent
                            </strong>
                            <span>
                                No standard PDF-level editing
                                restrictions were detected.
                            </span>
                        `
                        : accessEquivalent === "RO"
                            ? `
                                <strong>
                                    RO — Read-only equivalent
                                </strong>
                                <span>
                                    The PDF declares restrictions
                                    affecting document modification.
                                </span>
                            `
                            : `
                                <strong>
                                    Access state unknown
                                </strong>
                                <span>
                                    DocSleuth could not reliably
                                    determine editing access.
                                </span>
                            `
                }
            </div>
        </section>


        <div
            class="
                security-hero
                ${passwordClass}
            "
        >
            <div>
                <span>
                    OPENING PASSWORD
                </span>

                <strong>
                    ${escapeHtml(
                        passwordState
                    )}
                </strong>
            </div>

            <p>
                ${
                    passwordState === "REQUIRED"
                        ? "The document cannot be fully opened by the current analysis without the legitimate opening password."
                        : passwordState === "NOT REQUIRED"
                            ? "DocSleuth could access the document without an opening password."
                            : "DocSleuth could not conclusively determine the opening-password state."
                }
            </p>
        </div>


        <section class="intelligence-section">

            <h4>
                Protection Status
            </h4>

            <div class="forensic-grid">

                ${forensicMetric(
                    "Encryption",
                    encrypted
                        ? "Enabled"
                        : "Not detected"
                )}

                ${forensicMetric(
                    "Opening Password",
                    passwordState
                )}

                ${forensicMetric(
                    "Inspection",
                    inspection
                )}

                ${forensicMetric(
                    "Pages Accessible",
                    security.pages ??
                    analysis.pages ??
                    "Unknown"
                )}

            </div>

        </section>


        <section class="intelligence-section">

            <h4>
                Digital Signatures
            </h4>

            <div class="signature-panel">

                <div>
                    <span>
                        SIGNATURE STRUCTURES
                    </span>

                    <strong>
                        ${
                            signatureCount > 0
                                ? `${signatureCount} DETECTED`
                                : "NOT DETECTED"
                        }
                    </strong>
                </div>

                <p>
                    ByteRange evidence indicates
                    signature structure only.
                    Cryptographic trust validation
                    is not yet performed.
                </p>

            </div>

        </section>


        <section class="intelligence-section">

            <h4>
                Active & Embedded Content
            </h4>

            <div class="security-list">
                ${activeHtml}
            </div>

            <p class="analysis-caution">
                Structural presence alone does not
                establish malicious behavior.
            </p>

        </section>


        <details class="advanced-evidence">

            <summary>
                Advanced encryption & permission details
            </summary>

            <div class="advanced-evidence-body">

                <h4>
                    Encryption Dictionary
                </h4>

                ${tableFromObject(encryption)}

                <h4>
                    Permissions
                </h4>

                ${tableFromObject(permissions)}

            </div>

        </details>
    `;
}



function renderThreatIntel(data) {
    const panel =
        document.getElementById(
            "tab-threat-intel"
        );

    if (!panel) {
        return;
    }

    const ti =
        data.threat_intelligence || {};

    const summary =
        ti.summary || {};

    const indicators =
        ti.indicators || [];

    const network =
        ti.network || {};

    const origin =
        ti.origin_artifacts || [];

    const suspicious =
        ti.suspicious_patterns || [];

    const active =
        ti.active_content || [];

    const reputation =
        ti.reputation || {};

    const safe = (value) => {
        if (
            value === null ||
            value === undefined ||
            value === ""
        ) {
            return "Not found";
        }

        return escapeHtml(
            String(value)
        );
    };

    const indicatorRows =
        indicators.slice(0, 100).map(
            (item) => `
                <tr>
                    <td>
                        <span class="ti-badge">
                            ${safe(item.type)}
                        </span>
                    </td>

                    <td class="ti-indicator">
                        ${safe(
                            item.indicator
                        )}

                        ${
                            item.context
                                ? `
                                    <span
                                        class="
                                            ti-context
                                        "
                                    >
                                        ${safe(
                                            item.context
                                        )}
                                    </span>
                                `
                                : ""
                        }
                    </td>

                    <td>
                        ${
                            item.category
                                ? `
                                    <span
                                        class="
                                            ti-badge
                                            ${
                                                String(
                                                    item.category
                                                )
                                                .toLowerCase()
                                            }
                                        "
                                    >
                                        ${safe(
                                            item.category
                                        )}
                                    </span>
                                `
                                : "—"
                        }
                    </td>

                    <td>
                        ${safe(
                            item.source
                        )}
                    </td>

                    <td>
                        ${safe(
                            item.reputation
                        )}
                    </td>
                </tr>
            `
        ).join("");

    panel.innerHTML = `
        <div class="section-heading">
            <div>
                <span class="eyebrow">
                    THREAT INTELLIGENCE
                </span>

                <h3>
                    Threat Intelligence &
                    Origin Artifacts
                </h3>

                <p>
                    Extracts network indicators,
                    local-environment traces and
                    suspicious document artifacts
                    without sending evidence to
                    external services.
                </p>
            </div>
        </div>

        <div class="ti-hero">
            <span class="auth-label">
                LOCAL FORENSIC ANALYSIS
            </span>

            <strong>
                ${
                    Number(
                        summary.suspicious_patterns
                        || 0
                    ) > 0
                        ? "REVIEW INDICATORS"
                        : "NO LOCAL THREAT PATTERN DETECTED"
                }
            </strong>

            <p>
                ${safe(
                    ti.forensic_note
                )}
            </p>
        </div>

        <div class="ti-grid">
            <div class="ti-metric">
                <span>Indicators</span>
                <strong>
                    ${Number(
                        summary.total_indicators
                        || 0
                    )}
                </strong>
            </div>

            <div class="ti-metric">
                <span>URLs</span>
                <strong>
                    ${Number(
                        summary.urls || 0
                    )}
                </strong>
            </div>

            <div class="ti-metric">
                <span>Domains</span>
                <strong>
                    ${Number(
                        summary.domains || 0
                    )}
                </strong>
            </div>

            <div class="ti-metric">
                <span>Public IPs</span>
                <strong>
                    ${Number(
                        summary.public_ips || 0
                    )}
                </strong>
            </div>

            <div class="ti-metric">
                <span>Origin Artifacts</span>
                <strong>
                    ${Number(
                        summary.origin_artifacts
                        || 0
                    )}
                </strong>
            </div>
        </div>

        <section class="ti-section">
            <h4>
                Indicators of Compromise
            </h4>

            <div class="ti-card">
                ${
                    indicators.length
                        ? `
                            <table
                                class="ti-table"
                            >
                                <thead>
                                    <tr>
                                        <th>Type</th>
                                        <th>Indicator</th>
                                        <th>Class</th>
                                        <th>Source</th>
                                        <th>Reputation</th>
                                    </tr>
                                </thead>

                                <tbody>
                                    ${indicatorRows}
                                </tbody>
                            </table>
                        `
                        : `
                            <div class="ti-empty">
                                No network
                                indicators were
                                extracted.
                            </div>
                        `
                }
            </div>
        </section>

        <section class="ti-section">
            <h4>
                Network Artifacts
            </h4>

            <div class="ti-card">
                <div class="auth-table">
                    <div class="auth-row">
                        <span>
                            Public IP addresses
                        </span>
                        <strong>
                            ${
                                (
                                    network.public_ips
                                    || []
                                ).length
                                    ? (
                                        network.public_ips
                                        || []
                                    ).map(
                                        (item) =>
                                            safe(
                                                item.indicator
                                            )
                                    ).join("<br>")
                                    : "Not found"
                            }
                        </strong>
                    </div>

                    <div class="auth-row">
                        <span>
                            Private / local IPs
                        </span>
                        <strong>
                            ${
                                (
                                    network.private_ips
                                    || []
                                ).length
                                    ? (
                                        network.private_ips
                                        || []
                                    ).map(
                                        (item) =>
                                            `${safe(
                                                item.indicator
                                            )} (${safe(
                                                item.category
                                            )})`
                                    ).join("<br>")
                                    : "Not found"
                            }
                        </strong>
                    </div>

                    <div class="auth-row">
                        <span>
                            Hostnames
                        </span>
                        <strong>
                            ${
                                (
                                    network.hostnames
                                    || []
                                ).length
                                    ? (
                                        network.hostnames
                                        || []
                                    ).map(
                                        safe
                                    ).join("<br>")
                                    : "Not found"
                            }
                        </strong>
                    </div>
                </div>

                <div class="ti-warning">
                    An IP address or hostname
                    embedded in a document is not
                    automatically the address or
                    hostname of the computer that
                    created the file.
                </div>
            </div>
        </section>

        <section class="ti-section">
            <h4>
                Origin Artifacts
            </h4>

            <div class="ti-card">
                ${
                    origin.length
                        ? origin.map(
                            (item) => `
                                <div
                                    class="
                                        ti-origin
                                    "
                                >
                                    <span>
                                        ${safe(
                                            item.type
                                        )}
                                    </span>

                                    <strong>
                                        ${safe(
                                            item.value
                                        )}
                                    </strong>

                                    <p>
                                        ${safe(
                                            item.interpretation
                                        )}
                                    </p>
                                </div>
                            `
                        ).join("")
                        : `
                            <div class="ti-empty">
                                No local paths,
                                network shares or
                                hostnames were
                                identified.
                            </div>
                        `
                }
            </div>
        </section>

        <section class="ti-section">
            <h4>
                Suspicious Patterns
            </h4>

            <div class="ti-card">
                ${
                    suspicious.length
                        ? suspicious.map(
                            (item) => `
                                <div
                                    class="
                                        ti-origin
                                    "
                                >
                                    <span>
                                        ${safe(
                                            item.type
                                        )}
                                    </span>

                                    <strong>
                                        ${safe(
                                            item.indicator
                                        )}
                                    </strong>

                                    <p>
                                        ${safe(
                                            item.reason
                                        )}
                                    </p>
                                </div>
                            `
                        ).join("")
                        : `
                            <div class="ti-empty">
                                No Punycode,
                                IP-literal or URL
                                userinfo pattern was
                                detected.
                            </div>
                        `
                }
            </div>
        </section>

        <section class="ti-section">
            <h4>
                Active Content
            </h4>

            <div class="ti-card">
                ${
                    active.length
                        ? active.map(
                            (item) => `
                                <div
                                    class="
                                        ti-origin
                                    "
                                >
                                    <span>
                                        PDF INDICATOR
                                    </span>

                                    <strong>
                                        ${safe(
                                            item.type
                                        )}
                                    </strong>

                                    <p>
                                        ${safe(
                                            item.value
                                        )}
                                    </p>
                                </div>
                            `
                        ).join("")
                        : `
                            <div class="ti-empty">
                                No active-content
                                indicator was
                                supplied by the PDF
                                analyzer.
                            </div>
                        `
                }
            </div>
        </section>

        <section class="ti-section">
            <h4>
                Threat Reputation
            </h4>

            <div class="ti-card auth-table">
                <div class="auth-row">
                    <span>
                        Status
                    </span>
                    <strong>
                        ${safe(
                            reputation.status
                        )}
                    </strong>
                </div>

                <div class="auth-row">
                    <span>
                        Analysis mode
                    </span>
                    <strong>
                        ${safe(
                            reputation.mode
                        )}
                    </strong>
                </div>

                <div class="auth-row">
                    <span>
                        Privacy
                    </span>
                    <strong>
                        No indicators uploaded
                    </strong>
                </div>

                <p style="margin-top:14px">
                    ${safe(
                        reputation.explanation
                    )}
                </p>
            </div>
        </section>
    `;
}

function renderHistory(data) {
    const analysis = data.analysis || {};
    const revision =
        data.revision_intelligence || {};

    const standard =
        analysis.metadata || {};

    const raw =
        analysis.raw_metadata || {};

    const updates =
        analysis.incremental_updates || {};

    const structure =
        analysis.structure || {};

    const dates =
        analysis.dates || [];

    const created =
        standard.creation_date ||
        standard.CreationDate ||
        raw.CreationDate ||
        raw.creation_date;

    const modified =
        standard.modification_date ||
        standard.ModDate ||
        raw.ModDate ||
        raw.modification_date;

    const revisions =
        revision.revisions || [];

    const changes =
        revision.changes || [];

    const revisionCount =
        Number(
            revision.revision_count ??
            revisions.length ??
            0
        );

    const possibleUpdates =
        Number(
            revision.incremental_update_count ??
            updates.possible_incremental_updates ??
            0
        );

    const eofCount =
        updates.eof_count ??
        structure.eof_markers ??
        "Unknown";

    const startxrefCount =
        updates.startxref_count ??
        structure.startxref_markers ??
        "Unknown";

    const timeline = [];

    if (created) {
        timeline.push({
            label: "CREATED",
            value: formatPdfDate(created),
            detail:
                "Creation timestamp reported by document metadata."
        });
    }

    if (modified) {
        timeline.push({
            label: "MODIFIED",
            value: formatPdfDate(modified),
            detail:
                "Modification timestamp reported by document metadata."
        });
    }

    if (possibleUpdates > 0) {
        timeline.push({
            label: "REVISION EVIDENCE",
            value:
                `${possibleUpdates} incremental update(s)`,
            detail:
                "Physical PDF revision boundaries were detected."
        });
    }

    const timelineHtml =
        timeline.length
            ? timeline.map(
                (item) => `
                    <div class="timeline-entry">
                        <div class="timeline-line">
                            <div class="timeline-dot"></div>
                        </div>

                        <div class="timeline-content">
                            <span>
                                ${escapeHtml(item.label)}
                            </span>

                            <strong>
                                ${escapeHtml(item.value)}
                            </strong>

                            <p>
                                ${escapeHtml(item.detail)}
                            </p>
                        </div>
                    </div>
                `
            ).join("")
            : `
                <div class="empty-state">
                    No reliable timeline events were
                    generated from the currently
                    extracted evidence.
                </div>
            `;

    const revisionCards =
        revisions.length
            ? revisions.map(
                (item, index) => {
                    const isCurrent =
                        index === revisions.length - 1;

                    const title =
                        item.kind === "ORIGINAL"
                            ? "Original revision"
                            : `Revision ${item.revision}`;

                    const state =
                        isCurrent
                            ? "Current document state"
                            : "Earlier document state";

                    const recoverability =
                        item.recoverable_prefix
                            ? `
                                <span class="revision-badge">
                                    Earlier state retained
                                </span>
                            `
                            : `
                                <span class="revision-badge current">
                                    Current
                                </span>
                            `;

                    return `
                        <article class="revision-card">
                            <div class="revision-card-head">
                                <div>
                                    <span class="revision-number">
                                        REVISION ${escapeHtml(
                                            item.revision
                                        )}
                                    </span>

                                    <h5>
                                        ${escapeHtml(title)}
                                    </h5>
                                </div>

                                ${recoverability}
                            </div>

                            <p class="revision-state">
                                ${escapeHtml(state)}
                            </p>

                            <div class="revision-stats">
                                <div>
                                    <span>
                                        Document size
                                    </span>
                                    <strong>
                                        ${escapeHtml(
                                            formatBytes(
                                                item.document_size_at_revision
                                            )
                                        )}
                                    </strong>
                                </div>

                                <div>
                                    <span>
                                        Segment size
                                    </span>
                                    <strong>
                                        ${escapeHtml(
                                            formatBytes(
                                                item.revision_bytes
                                            )
                                        )}
                                    </strong>
                                </div>

                                <div>
                                    <span>
                                        Object markers
                                    </span>
                                    <strong>
                                        ${escapeHtml(
                                            item.objects_in_segment
                                        )}
                                    </strong>
                                </div>

                                <div>
                                    <span>
                                        New objects
                                    </span>
                                    <strong>
                                        ${escapeHtml(
                                            item.new_object_markers
                                        )}
                                    </strong>
                                </div>
                            </div>
                        </article>
                    `;
                }
            ).join("")
            : `
                <div class="empty-state">
                    Detailed physical revision boundaries
                    were not available for this document.
                </div>
            `;

    const changesHtml =
        changes.length
            ? changes.map(
                (change) => `
                    <div class="revision-change">
                        <div>
                            <strong>
                                Revision
                                ${escapeHtml(
                                    change.from_revision
                                )}
                                →
                                ${escapeHtml(
                                    change.to_revision
                                )}
                            </strong>

                            <span>
                                ${escapeHtml(
                                    formatBytes(
                                        change.bytes_added
                                    )
                                )}
                                added
                            </span>
                        </div>

                        <div class="revision-change-metrics">
                            <span>
                                +${escapeHtml(
                                    change.new_object_markers
                                )}
                                new object marker(s)
                            </span>

                            <span>
                                ${escapeHtml(
                                    change.repeated_object_markers
                                )}
                                repeated object marker(s)
                            </span>
                        </div>

                        <p>
                            ${escapeHtml(
                                change.interpretation
                            )}
                        </p>
                    </div>
                `
            ).join("")
            : `
                <div class="empty-state compact">
                    No transition between multiple
                    revisions was detected.
                </div>
            `;

    const interpretation =
        revision.interpretation || {};

    const interpretationText =
        interpretation.summary ||
        (
            possibleUpdates > 0
                ? (
                    "Multiple PDF revision markers were "
                    + "detected. This can be consistent "
                    + "with legitimate incremental updates."
                )
                : (
                    "No evidence of multiple physical PDF "
                    + "revision boundaries was detected."
                )
        );

    document.getElementById(
        "tab-history"
    ).innerHTML = `
        <div class="intelligence-header">
            <div>
                <div class="overview-kicker">
                    DOCUMENT HISTORY
                </div>

                <h3 class="section-title">
                    Revision Intelligence
                </h3>

                <p>
                    Reconstructs available document states
                    and revision evidence without assuming
                    that a change was improper.
                </p>
            </div>
        </div>


        <section class="intelligence-section">

            <div class="revision-hero">
                <div>
                    <span class="revision-hero-label">
                        DOCUMENT STATES
                    </span>

                    <strong>
                        ${escapeHtml(
                            revisionCount || 1
                        )}
                    </strong>

                    <p>
                        ${
                            revisionCount > 1
                                ? (
                                    "Multiple physical PDF "
                                    + "revisions detected"
                                )
                                : "Single PDF revision detected"
                        }
                    </p>
                </div>

                <div class="revision-hero-side">
                    <span>
                        Incremental updates
                    </span>

                    <strong>
                        ${escapeHtml(possibleUpdates)}
                    </strong>
                </div>
            </div>

        </section>


        <section class="intelligence-section">

            <h4>
                Document States
            </h4>

            <p class="section-helper">
                Earlier states are reconstructed from
                physical PDF EOF boundaries. These states
                may represent legitimate saves, signatures,
                annotations or edits.
            </p>

            <div class="revision-list">
                ${revisionCards}
            </div>

        </section>


        <section class="intelligence-section">

            <h4>
                What Changed Between Revisions
            </h4>

            <div class="revision-changes">
                ${changesHtml}
            </div>

        </section>


        <section class="intelligence-section">

            <h4>
                Forensic Timeline
            </h4>

            <div class="forensic-timeline">
                ${timelineHtml}
            </div>

        </section>


        <section class="intelligence-section">

            <h4>
                Revision Indicators
            </h4>

            <div class="forensic-grid">

                ${forensicMetric(
                    "Document States",
                    revisionCount || 1
                )}

                ${forensicMetric(
                    "Incremental Updates",
                    possibleUpdates
                )}

                ${forensicMetric(
                    "EOF Markers",
                    eofCount
                )}

                ${forensicMetric(
                    "startxref Markers",
                    startxrefCount
                )}

                ${forensicMetric(
                    "Internal Date Strings",
                    dates.length
                )}

            </div>

            <div class="history-explanation">
                <strong>
                    Forensic interpretation
                </strong>

                <p>
                    ${escapeHtml(
                        interpretationText
                    )}
                </p>

                <p>
                    Incremental updates are a normal PDF
                    feature and can occur after editing,
                    signing, annotating or saving a
                    document. Their presence is evidence
                    of revision structure, not proof of
                    tampering.
                </p>
            </div>

        </section>


        <details class="advanced-evidence">

            <summary>
                Advanced revision evidence
            </summary>

            <div class="advanced-evidence-body">

                <h5>
                    Revision Intelligence
                </h5>

                ${tableFromObject(revision)}

                <h5>
                    Raw PDF Markers
                </h5>

                ${tableFromObject(updates)}

            </div>

        </details>
    `;
}

function renderStructure(data) {
    const analysis =
        data.analysis || {};

    const structure =
        analysis.structure || {};

    const updates =
        analysis.incremental_updates || {};

    const indicators =
        analysis.indicators || {};

    const signatures =
        analysis.signatures || {};

    const objects =
        data.investigation?.objects || [];

    const objectSummary =
        summarizeObjects(objects);

    const pages =
        analysis.pages ??
        objectSummary.pages ??
        "Unknown";

    const totalObjects =
        analysis.objects?.count ??
        structure.object_markers ??
        objects.length;

    const attachments =
        structure.attachments || 0;

    const possibleUpdates =
        updates.possible_incremental_updates || 0;

    const eof =
        updates.eof_count ??
        structure.eof_markers ??
        0;

    const xref =
        structure.xref_markers || 0;

    const startxref =
        structure.startxref_markers || 0;

    const signatureCount =
        signatures.byte_range_count || 0;

    const composition = `
        <div class="v5-grid four">
            ${simpleMetric(
                "Pages",
                String(pages)
            )}

            ${simpleMetric(
                "PDF objects",
                String(totalObjects)
            )}

            ${simpleMetric(
                "Images",
                String(objectSummary.images),
                "Identified from PDF object types"
            )}

            ${simpleMetric(
                "Attachments",
                String(attachments)
            )}

            ${simpleMetric(
                "Forms",
                String(
                    getIndicatorCount(
                        indicators,
                        "acroform"
                    )
                )
            )}

            ${simpleMetric(
                "Signatures",
                String(signatureCount)
            )}

            ${simpleMetric(
                "Scripts",
                String(
                    getIndicatorCount(
                        indicators,
                        "javascript"
                    )
                )
            )}

            ${simpleMetric(
                "Annotations",
                String(
                    objectSummary.annotations
                )
            )}
        </div>
    `;

    const healthItems = [
        {
            ok: analysis.valid === true,
            label: "PDF parser",
            value: analysis.valid
                ? "Document parsed successfully"
                : "Parser reported a problem"
        },
        {
            ok: xref > 0 || startxref > 0,
            label: "Cross-reference",
            value: xref > 0 || startxref > 0
                ? "Reference structure detected"
                : "Traditional xref marker not detected"
        },
        {
            ok: eof > 0,
            label: "End-of-file",
            value: eof > 0
                ? `${eof} EOF marker(s) detected`
                : "EOF marker not detected"
        },
        {
            ok: possibleUpdates === 0,
            label: "Revision structure",
            value: possibleUpdates === 0
                ? "No additional PDF revision detected"
                : `${possibleUpdates} possible additional revision(s)`
        }
    ];

    const health = `
        <div class="health-list">
            ${healthItems.map(
                item => `
                    <div class="health-item">
                        <span class="${
                            item.ok
                                ? "health-good"
                                : "health-review"
                        }">
                            ${
                                item.ok
                                    ? "✓"
                                    : "!"
                            }
                        </span>

                        <div>
                            <strong>
                                ${escapeHtml(item.label)}
                            </strong>

                            <div>
                                ${escapeHtml(item.value)}
                            </div>
                        </div>
                    </div>
                `
            ).join("")}
        </div>
    `;

    document.getElementById("tab-structure").innerHTML = `
        <div class="v5-page">
            <div class="v5-page-header">
                <div class="v5-eyebrow">
                    DOCUMENT STRUCTURE
                </div>

                <h2>
                    PDF Composition & Health
                </h2>

                <p>
                    A human-readable view of how the PDF is built.
                    Technical syntax remains available below.
                </p>
            </div>

            ${v5Section(
                "",
                "Document Composition",
                "Major components identified in the PDF.",
                composition
            )}

            ${v5Section(
                "",
                "PDF Health",
                "Structural indicators used to understand whether the document is internally consistent.",
                health
            )}

            <details class="advanced-box">
                <summary>
                    Technical PDF structure
                </summary>

                <div class="advanced-content">
                    <h4>Structure markers</h4>
                    ${tableFromObject(structure)}

                    <h4>Revision evidence</h4>
                    ${tableFromObject(updates)}
                </div>
            </details>
        </div>
    `;
}




function hexOffset(value) {
    if (
        value === null ||
        value === undefined
    ) {
        return "—";
    }

    return (
        "0x" +
        Number(value)
            .toString(16)
            .toUpperCase()
            .padStart(8, "0")
    );
}


function goToHex(offset) {
    activateTab("hex");

    window.setTimeout(
        () => {
            const rowOffset =
                Math.floor(
                    Number(offset) / 16
                ) * 16;

            const row =
                document.querySelector(
                    `[data-hex-offset="${rowOffset}"]`
                );

            if (!row) {
                return;
            }

            document
                .querySelectorAll(
                    ".hex-row.highlight"
                )
                .forEach(
                    (item) =>
                        item.classList.remove(
                            "highlight"
                        )
                );

            row.classList.add(
                "highlight"
            );

            row.scrollIntoView({
                behavior: "smooth",
                block: "center"
            });
        },
        80
    );
}


function renderObjects(data) {
    const analysis =
        data.analysis || {};

    const objects =
        data.investigation?.objects || [];

    const structure =
        analysis.structure || {};

    const indicators =
        analysis.indicators || {};

    const summary =
        summarizeObjects(objects);

    const cards = `
        <div class="v5-grid four">
            ${simpleMetric(
                "Pages",
                String(
                    analysis.pages ??
                    summary.pages ??
                    "Unknown"
                )
            )}

            ${simpleMetric(
                "Images",
                String(summary.images)
            )}

            ${simpleMetric(
                "Fonts",
                String(summary.fonts)
            )}

            ${simpleMetric(
                "Attachments",
                String(
                    structure.attachments || 0
                )
            )}

            ${simpleMetric(
                "Annotations",
                String(summary.annotations)
            )}

            ${simpleMetric(
                "Forms",
                String(
                    getIndicatorCount(
                        indicators,
                        "acroform"
                    )
                )
            )}

            ${simpleMetric(
                "Scripts",
                String(
                    getIndicatorCount(
                        indicators,
                        "javascript"
                    )
                )
            )}

            ${simpleMetric(
                "Signatures",
                String(
                    analysis.signatures
                        ?.byte_range_count || 0
                )
            )}
        </div>
    `;

    const interesting =
        objects.filter(
            object =>
                object.has_javascript ||
                object.has_uri ||
                object.has_signature ||
                String(
                    object.subtype || ""
                ).toLowerCase() === "image" ||
                String(
                    object.type || ""
                ).toLowerCase() === "filespec"
        );

    const interestingHtml =
        interesting.length
            ? `
                <div class="content-list">
                    ${interesting.slice(
                        0,
                        30
                    ).map(
                        object => `
                            <div class="content-item">
                                <div>
                                    <strong>
                                        ${escapeHtml(
                                            friendlyObjectName(
                                                object.type,
                                                object.subtype
                                            )
                                        )}
                                    </strong>

                                    <div class="content-description">
                                        PDF object ${
                                            object.object
                                        } · offset 0x${Number(
                                            object.offset || 0
                                        ).toString(
                                            16
                                        ).toUpperCase()}
                                    </div>
                                </div>

                                <div class="content-tags">
                                    ${
                                        object.has_javascript
                                            ? `<span>JavaScript</span>`
                                            : ""
                                    }

                                    ${
                                        object.has_uri
                                            ? `<span>Link</span>`
                                            : ""
                                    }

                                    ${
                                        object.has_signature
                                            ? `<span>Signature</span>`
                                            : ""
                                    }
                                </div>
                            </div>
                        `
                    ).join("")}
                </div>
            `
            : `
                <div class="empty-state">
                    No especially notable content objects
                    were identified by the current inspection.
                </div>
            `;

    const technicalRows =
        objects.slice(
            0,
            250
        ).map(
            object => `
                <tr>
                    <td>
                        ${escapeHtml(
                            `${object.object} ${object.generation}`
                        )}
                    </td>

                    <td>
                        ${escapeHtml(
                            friendlyObjectName(
                                object.type,
                                object.subtype
                            )
                        )}
                    </td>

                    <td>
                        ${escapeHtml(
                            object.type ||
                            "Unknown"
                        )}
                    </td>

                    <td>
                        0x${Number(
                            object.offset || 0
                        ).toString(
                            16
                        ).toUpperCase()}
                    </td>
                </tr>
            `
        ).join("");

    document.getElementById("tab-objects").innerHTML = `
        <div class="v5-page">
            <div class="v5-page-header">
                <div class="v5-eyebrow">
                    DOCUMENT CONTENTS
                </div>

                <h2>
                    What's Inside This PDF?
                </h2>

                <p>
                    Content is grouped by meaning instead of exposing
                    raw PDF object syntax first.
                </p>
            </div>

            ${v5Section(
                "",
                "Content Summary",
                "Major content categories discovered in the document.",
                cards
            )}

            ${v5Section(
                "",
                "Interesting Content",
                "Items that may be useful during forensic review.",
                interestingHtml
            )}

            <details class="advanced-box">
                <summary>
                    Technical Object Explorer
                    (${objects.length} objects)
                </summary>

                <div class="advanced-content">
                    ${
                        objects.length
                            ? `
                                <table class="data-table">
                                    <thead>
                                        <tr>
                                            <th>Object</th>
                                            <th>Meaning</th>
                                            <th>PDF type</th>
                                            <th>Offset</th>
                                        </tr>
                                    </thead>

                                    <tbody>
                                        ${technicalRows}
                                    </tbody>
                                </table>
                            `
                            : `
                                <div class="empty-state">
                                    No PDF objects were indexed.
                                </div>
                            `
                    }
                </div>
            </details>
        </div>
    `;
}





function renderObjectGraph(data) {
    const panel =
        document.getElementById(
            "tab-object-graph"
        );

    if (!panel) {
        return;
    }

    const graph =
        data.object_graph || {};

    const summary =
        graph.summary || {};

    const nodes =
        graph.nodes || [];

    const findings =
        graph.findings || [];

    const roots =
        graph.roots || [];

    const methodology =
        graph.methodology || {};

    const safe = (value) =>
        escapeHtml(
            String(
                value ??
                "Not available"
            )
        );

    const metric = (
        label,
        value
    ) => `
        <div class="og-metric">
            <span>
                ${safe(label)}
            </span>
            <strong>
                ${safe(value)}
            </strong>
        </div>
    `;

    const visibleNodes =
        [
            ...nodes.filter(
                node =>
                    node.risk !== "INFO"
            ),
            ...nodes.filter(
                node =>
                    node.risk === "INFO"
            )
        ].slice(
            0,
            250
        );

    const nodeHtml =
        visibleNodes.length
            ? visibleNodes.map(
                node => `
                    <button
                        class="og-node"
                        type="button"
                        data-og-node="${
                            safe(node.id)
                        }"
                    >
                        <div
                            class="og-node-id"
                        >
                            #${safe(
                                node.id
                            )}
                        </div>

                        <div
                            class="og-node-main"
                        >
                            <strong>
                                ${safe(
                                    friendlyObjectName(
                                        node.type,
                                        node.subtype
                                    )
                                )}
                            </strong>

                            <span>
                                ${
                                    Number(
                                        (
                                            node.references
                                            || []
                                        ).length
                                    )
                                }
                                outgoing reference(s)
                                · offset 0x${
                                    Number(
                                        node.offset
                                        || 0
                                    )
                                    .toString(16)
                                    .toUpperCase()
                                }
                            </span>
                        </div>

                        <span
                            class="
                                og-risk
                                ${safe(
                                    String(
                                        node.risk
                                        || "INFO"
                                    )
                                    .toLowerCase()
                                )}
                            "
                        >
                            ${safe(
                                node.risk
                                || "INFO"
                            )}
                        </span>
                    </button>
                `
            ).join("")
            : `
                <div class="
                    og-inspector-empty
                ">
                    No physical PDF objects
                    were available for graph
                    construction.
                </div>
            `;

    const findingsHtml =
        findings.length
            ? findings.slice(
                0,
                100
            ).map(
                item => `
                    <div
                        class="og-finding"
                    >
                        <div
                            class="
                                og-severity
                            "
                        >
                            ${safe(
                                item.severity
                            )}
                        </div>

                        <div>
                            <strong>
                                ${safe(
                                    item.title
                                )}
                            </strong>

                            <p>
                                ${safe(
                                    item.description
                                )}
                            </p>
                        </div>

                        <div
                            class="
                                og-object-link
                            "
                        >
                            ${
                                item.object
                                    ? `#${safe(
                                        item.object
                                    )}`
                                    : "—"
                            }

                            ${
                                item.related
                                    ? `<br>→ #${safe(
                                        item.related
                                    )}`
                                    : ""
                            }
                        </div>
                    </div>
                `
            ).join("")
            : `
                <div
                    class="
                        og-inspector-empty
                    "
                >
                    No structural anomaly
                    finding was generated by
                    the current heuristic.
                </div>
            `;

    panel.innerHTML = `
        <div class="v5-page">
            <div
                class="v5-page-header"
            >
                <div
                    class="v5-eyebrow"
                >
                    STRUCTURAL FORENSICS
                </div>

                <h2>
                    PDF Object Graph
                </h2>

                <p>
                    Reconstructs relationships
                    between physical PDF objects
                    and highlights structural
                    evidence that may warrant
                    deeper forensic review.
                </p>
            </div>

            <div class="og-hero">
                <span
                    class="auth-label"
                >
                    STATIC OBJECT
                    RELATIONSHIP ANALYSIS
                </span>

                <strong>
                    ${
                        Number(
                            summary.findings
                            || 0
                        ) > 0
                            ? `${Number(
                                summary.findings
                                || 0
                            )} review finding(s)`
                            : "No structural finding generated"
                    }
                </strong>

                <p>
                    The graph is reconstructed
                    from physical indirect
                    objects and references.
                    Results are forensic
                    observations and heuristic
                    candidates, not proof of
                    document tampering.
                </p>
            </div>

            <div class="og-metrics">
                ${metric(
                    "Objects",
                    summary.objects || 0
                )}

                ${metric(
                    "References",
                    summary.references || 0
                )}

                ${metric(
                    "Streams",
                    summary.streams || 0
                )}

                ${metric(
                    "Risk Objects",
                    summary.risk_objects || 0
                )}

                ${metric(
                    "Orphan Candidates",
                    summary.orphan_candidates || 0
                )}

                ${metric(
                    "Dangling References",
                    summary.dangling_references || 0
                )}

                ${metric(
                    "Repeated Definitions",
                    summary.duplicate_definitions || 0
                )}

                ${metric(
                    "Reachable Objects",
                    summary.reachable_objects || 0
                )}

                ${metric(
                    "EOF Markers",
                    summary.eof_markers || 0
                )}

                ${metric(
                    "startxref Markers",
                    summary.startxref_markers || 0
                )}

                ${metric(
                    "/Prev Markers",
                    summary.prev_markers || 0
                )}

                ${metric(
                    "Root References",
                    roots.length
                )}
            </div>

            <div class="og-layout">
                <div class="og-card">
                    <div
                        class="
                            og-card-head
                        "
                    >
                        <strong>
                            Object Relationship
                            Explorer
                        </strong>

                        <span>
                            Risk-bearing objects
                            are shown first.
                            Select an object to
                            inspect its evidence.
                        </span>
                    </div>

                    <div
                        class="og-graph"
                        id="ogGraph"
                    >
                        ${nodeHtml}
                    </div>
                </div>

                <div class="og-card">
                    <div
                        class="
                            og-card-head
                        "
                    >
                        <strong>
                            Evidence Inspector
                        </strong>

                        <span>
                            Physical object
                            details and outgoing
                            relationships.
                        </span>
                    </div>

                    <div
                        class="og-inspector"
                        id="ogInspector"
                    >
                        <div
                            class="
                                og-inspector-empty
                            "
                        >
                            Select an object from
                            the relationship
                            explorer.
                        </div>
                    </div>
                </div>
            </div>

            <div
                class="
                    og-card
                    og-findings
                "
            >
                <div
                    class="
                        og-card-head
                    "
                >
                    <strong>
                        Structural Anomaly
                        Engine
                    </strong>

                    <span>
                        Relationships and
                        physical structures
                        requiring review.
                    </span>
                </div>

                ${findingsHtml}
            </div>

            <div
                class="og-methodology"
            >
                <strong>
                    ${safe(
                        methodology.status
                        || "FORENSIC HEURISTIC"
                    )}
                </strong>
                ·
                ${safe(
                    methodology.note
                    || ""
                )}
            </div>
        </div>
    `;

    const inspector =
        document.getElementById(
            "ogInspector"
        );

    const buttons =
        panel.querySelectorAll(
            "[data-og-node]"
        );

    const showNode = (
        nodeId,
        button
    ) => {
        const node =
            nodes.find(
                item =>
                    String(item.id)
                    === String(nodeId)
            );

        if (!node || !inspector) {
            return;
        }

        buttons.forEach(
            item =>
                item.classList.remove(
                    "selected"
                )
        );

        if (button) {
            button.classList.add(
                "selected"
            );
        }

        const flags =
            node.flags || [];

        const refs =
            node.references || [];

        inspector.innerHTML = `
            <div class="og-field">
                <span>Object</span>
                <strong>
                    #${safe(node.id)}
                </strong>
            </div>

            <div class="og-field">
                <span>
                    Interpretation
                </span>
                <strong>
                    ${safe(
                        node.meaning
                    )}
                </strong>
            </div>

            <div class="og-field">
                <span>
                    Type
                </span>
                <strong>
                    ${safe(
                        node.type
                    )}
                    ${
                        node.subtype
                            ? ` / ${safe(
                                node.subtype
                            )}`
                            : ""
                    }
                </strong>
            </div>

            <div class="og-field">
                <span>
                    Physical offset
                </span>
                <code>
                    0x${
                        Number(
                            node.offset
                            || 0
                        )
                        .toString(16)
                        .toUpperCase()
                    }
                </code>
            </div>

            <div class="og-field">
                <span>
                    Length
                </span>
                <strong>
                    ${safe(
                        node.length || 0
                    )} bytes
                </strong>
            </div>

            <div class="og-field">
                <span>
                    Forensic flags
                </span>

                <div class="og-tags">
                    ${
                        flags.length
                            ? flags.map(
                                flag => `
                                    <span
                                        class="
                                            og-tag
                                        "
                                    >
                                        ${safe(
                                            flag
                                        )}
                                    </span>
                                `
                            ).join("")
                            : `
                                <span
                                    class="
                                        og-tag
                                    "
                                >
                                    None
                                </span>
                            `
                    }
                </div>
            </div>

            <div class="og-field">
                <span>
                    References
                </span>

                <strong>
                    ${
                        refs.length
                            ? refs.map(
                                ref =>
                                    `#${safe(
                                        ref
                                    )}`
                            ).join(
                                "<br>"
                            )
                            : "None indexed"
                    }
                </strong>
            </div>

            <div class="og-field">
                <span>
                    Raw object preview
                </span>

                <div
                    class="og-preview"
                >${safe(
                    node.preview
                    || "No preview available."
                )}</div>
            </div>
        `;
    };

    buttons.forEach(
        button => {
            button.addEventListener(
                "click",
                () => {
                    showNode(
                        button.dataset
                            .ogNode,
                        button
                    );
                }
            );
        }
    );

    if (buttons.length) {
        showNode(
            buttons[0].dataset
                .ogNode,
            buttons[0]
        );
    }
}

function renderLinks(data) {
    const links =
        data.investigation
            ?.links || [];

    const container =
        document.getElementById(
            "tab-links"
        );

    if (!links.length) {
        container.innerHTML = `
            <h3 class="section-title">
                Link Intelligence
            </h3>

            <div class="empty-state">
                <strong>
                    No external web URLs identified.
                </strong>

                <br><br>

                DocSleuth inspected the raw
                document for HTTP and HTTPS
                references. No matching URLs
                were found in the inspected
                evidence.
            </div>
        `;

        return;
    }

    const domains =
        new Set(
            links.map(
                (item) =>
                    item.domain
            )
        );

    const occurrences =
        links.reduce(
            (total, item) =>
                total +
                Number(
                    item.occurrences || 0
                ),
            0
        );

    const cards =
        links.map(
            (item) => `
                <article class="link-card">

                    <div class="link-domain">
                        ${escapeHtml(
                            item.domain
                        )}
                    </div>

                    <div class="link-url">
                        ${escapeHtml(
                            item.url
                        )}
                    </div>

                    <div class="link-meta">
                        <span>
                            TYPE:
                            ${escapeHtml(
                                item.type
                            )}
                        </span>

                        <span>
                            OCCURRENCES:
                            ${escapeHtml(
                                item.occurrences
                            )}
                        </span>

                        <span>
                            FIRST OFFSET:
                            ${
                                hexOffset(
                                    item
                                        .offsets?.[0]
                                )
                            }
                        </span>

                        <button
                            class="mini-button link-hex-button"
                            data-offset="${
                                item.offsets?.[0] ??
                                0
                            }"
                            type="button"
                        >
                            View evidence
                        </button>
                    </div>

                </article>
            `
        ).join("");

    container.innerHTML = `
        <h3 class="section-title">
            Link Intelligence
        </h3>

        <div class="link-summary">
            <div class="link-stat">
                <div class="link-stat-label">
                    Unique URLs
                </div>

                <div class="link-stat-value">
                    ${links.length}
                </div>
            </div>

            <div class="link-stat">
                <div class="link-stat-label">
                    Domains
                </div>

                <div class="link-stat-value">
                    ${domains.size}
                </div>
            </div>

            <div class="link-stat">
                <div class="link-stat-label">
                    Occurrences
                </div>

                <div class="link-stat-value">
                    ${occurrences}
                </div>
            </div>
        </div>

        ${cards}
    `;

    document
        .querySelectorAll(
            ".link-hex-button"
        )
        .forEach(
            (button) => {
                button.addEventListener(
                    "click",
                    () => goToHex(
                        Number(
                            button.dataset.offset
                        )
                    )
                );
            }
        );
}


function evidenceTitle(name) {
    const titles = {
        software: "Software & Producer",
        dates: "Dates",
        emails: "Email Addresses",
        urls: "URLs",
        file_paths: "File Paths",
        pdf_names: "PDF Structural Names",
        interesting_text: "Metadata Evidence"
    };

    return (
        titles[name] ||
        name
    );
}


function renderEvidence(data) {
    const evidence =
        data.investigation?.evidence || {};

    const categories =
        evidence.categories || {};

    const counts =
        evidence.counts || {};

    const labels = {
        software: "Software & Producer",
        dates: "Dates",
        emails: "Email Addresses",
        urls: "URLs",
        file_paths: "File Paths",
        pdf_names: "PDF Structural Names",
        interesting_text: "Metadata Evidence"
    };

    const summaryKeys = [
        "software",
        "dates",
        "emails",
        "urls",
        "file_paths",
        "interesting_text"
    ];

    const summary = `
        <div class="v5-grid four">
            ${summaryKeys.map(
                key =>
                    simpleMetric(
                        labels[key],
                        String(
                            counts[key] || 0
                        )
                    )
            ).join("")}
        </div>
    `;

    function evidenceValue(
        key,
        item
    ) {
        if (key === "dates") {
            return humanPdfDate(
                item.value
            ) || item.value;
        }

        return item.value;
    }

    function evidenceSource(
        key,
        item
    ) {
        if (key === "dates") {
            return "PDF date string";
        }

        if (
            key === "interesting_text"
        ) {
            return "Document metadata";
        }

        if (key === "software") {
            return "Software trace";
        }

        return "Raw document evidence";
    }

    const sections =
        Object.entries(categories)
            .filter(
                ([, items]) =>
                    Array.isArray(items) &&
                    items.length
            )
            .map(
                ([key, items]) => {
                    const rows =
                        items.map(
                            item => `
                                <div class="evidence-v5-item">
                                    <div class="evidence-v5-type">
                                        ${escapeHtml(
                                            item.evidence_type ||
                                            "FACT"
                                        )}
                                    </div>

                                    <div class="evidence-v5-main">
                                        <div class="evidence-v5-value">
                                            ${escapeHtml(
                                                evidenceValue(
                                                    key,
                                                    item
                                                )
                                            )}
                                        </div>

                                        ${
                                            key === "dates"
                                                ? `
                                                    <div class="evidence-v5-raw">
                                                        Raw:
                                                        ${escapeHtml(
                                                            item.value
                                                        )}
                                                    </div>
                                                `
                                                : ""
                                        }

                                        <div class="evidence-v5-detail">
                                            ${escapeHtml(
                                                item.detail || ""
                                            )}
                                        </div>

                                        <div class="evidence-v5-source">
                                            Source:
                                            ${escapeHtml(
                                                evidenceSource(
                                                    key,
                                                    item
                                                )
                                            )}
                                        </div>
                                    </div>

                                    <div class="evidence-v5-offset">
                                        ${
                                            item.offset !== null &&
                                            item.offset !== undefined
                                                ? `0x${Number(
                                                    item.offset
                                                ).toString(
                                                    16
                                                ).toUpperCase()
                                                .padStart(
                                                    8,
                                                    "0"
                                                )}`
                                                : "No raw offset"
                                        }
                                    </div>
                                </div>
                            `
                        ).join("");

                    return v5Section(
                        "",
                        labels[key] || key,
                        key === "dates"
                            ? "Human-readable interpretation with the original PDF value preserved."
                            : "",
                        `<div class="evidence-v5-list">${rows}</div>`
                    );
                }
            ).join("");

    document.getElementById("tab-evidence").innerHTML = `
        <div class="v5-page">
            <div class="v5-page-header">
                <div class="v5-eyebrow">
                    FORENSIC EVIDENCE
                </div>

                <h2>
                    Evidence Extractor
                </h2>

                <p>
                    Extracted artifacts are interpreted for readability
                    while preserving their original forensic values.
                </p>
            </div>

            ${summary}

            ${sections || `
                <div class="empty-state">
                    No classified evidence was extracted.
                </div>
            `}
        </div>
    `;
}




function renderHex(data) {
    const hex =
        data.investigation?.hex || {};

    const regions =
        hex.regions || [];

    const rows =
        hex.rows || [];

    const importantKinds = new Set([
        "header",
        "signature",
        "xref",
        "trailer",
        "startxref",
        "eof"
    ]);

    const important =
        regions.filter(
            region =>
                importantKinds.has(
                    region.kind
                )
        );

    const regionHtml =
        important.length
            ? `
                <div class="raw-region-list">
                    ${important.slice(
                        0,
                        40
                    ).map(
                        region => `
                            <div class="raw-region">
                                <div class="raw-region-offset">
                                    0x${Number(
                                        region.offset || 0
                                    ).toString(
                                        16
                                    ).toUpperCase()
                                    .padStart(
                                        8,
                                        "0"
                                    )}
                                </div>

                                <div>
                                    <strong>
                                        ${escapeHtml(
                                            region.label
                                        )}
                                    </strong>

                                    <div>
                                        ${escapeHtml(
                                            region.meaning ||
                                            ""
                                        )}
                                    </div>
                                </div>
                            </div>
                        `
                    ).join("")}
                </div>
            `
            : `
                <div class="empty-state">
                    No highlighted raw regions were identified.
                </div>
            `;

    const technicalRows =
        rows.slice(
            0,
            4096
        ).map(
            row => `
                <div class="hex-row">
                    <span class="hex-offset">
                        ${escapeHtml(
                            row.offset_hex
                        )}
                    </span>

                    <span class="hex-bytes">
                        ${escapeHtml(
                            row.hex
                        )}
                    </span>

                    <span class="hex-ascii">
                        ${escapeHtml(
                            row.ascii
                        )}
                    </span>
                </div>
            `
        ).join("");

    document.getElementById("tab-hex").innerHTML = `
        <div class="v5-page">
            <div class="v5-page-header">
                <div class="v5-eyebrow">
                    RAW EVIDENCE
                </div>

                <h2>
                    Important File Regions
                </h2>

                <p>
                    DocSleuth highlights meaningful byte regions first.
                    The traditional hex dump remains available for
                    advanced examination.
                </p>
            </div>

            <div class="v5-grid three">
                ${simpleMetric(
                    "File size",
                    formatBytes(
                        hex.file_size || 0
                    )
                )}

                ${simpleMetric(
                    "Bytes indexed",
                    formatBytes(
                        hex.bytes_in_view || 0
                    )
                )}

                ${simpleMetric(
                    "Interesting regions",
                    String(
                        important.length
                    )
                )}
            </div>

            ${v5Section(
                "",
                "Forensic Landmarks",
                "Important regions identified in the raw PDF structure.",
                regionHtml
            )}

            <details class="advanced-box">
                <summary>
                    Technical Hex Dump
                </summary>

                <div class="advanced-content">
                    ${
                        hex.truncated
                            ? `
                                <div class="v5-notice">
                                    The technical view is limited
                                    to the indexed portion of the file.
                                </div>
                            `
                            : ""
                    }

                    <div class="hex-dump">
                        ${technicalRows}
                    </div>
                </div>
            </details>
        </div>
    `;
}


function activateTab(name) {
    tabs.forEach(
        (tab) => {
            tab.classList.toggle(
                "active",
                tab.dataset.tab === name
            );
        }
    );

    document
        .querySelectorAll(
            ".tab-panel"
        )
        .forEach(
            (panel) => {
                panel.classList.remove(
                    "active"
                );
            }
        );

    const target =
        document.getElementById(
            `tab-${name}`
        );

    if (target) {
        target.classList.add(
            "active"
        );

        target.scrollIntoView({
            behavior: "smooth",
            block: "nearest"
        });
    }
}


function renderResults(data) {
    analysisData = data;

    const identity =
        data.identity || {};

    caseFilename.textContent =
        identity.filename ||
        "Document";

    renderSummary(data);
    renderOverview(data);
    renderMetadata(data);
    renderSecurity(data);
    renderAuthenticity(data);
    renderThreatIntel(data);
    renderHistory(data);
    renderStructure(data);
    renderObjects(data);
    renderObjectGraph(data);
    renderLinks(data);
    renderEvidence(data);
    renderHex(data);
    renderHashes(data);

    activateTab("overview");

    results.classList.remove(
        "hidden"
    );

    results.scrollIntoView({
        behavior: "smooth",
        block: "start"
    });
}





function validatePdfFile(file) {
    if (!file) {
        return {
            valid: false,
            message: "No file was selected."
        };
    }

    const filename =
        String(file.name || "");

    const extension =
        filename.includes(".")
            ? filename
                .split(".")
                .pop()
                .toLowerCase()
            : "";

    if (extension !== "pdf") {
        return {
            valid: false,
            message:
                "Unsupported document format.\n\n" +
                "DocSleuth currently analyzes " +
                "PDF documents only.\n\n" +
                "Received: " +
                (
                    extension
                        ? extension.toUpperCase()
                        : "UNKNOWN"
                ) +
                "\nExpected: PDF"
        };
    }

    return {
        valid: true,
        message: ""
    };
}

async function analyzeFile(file) {
    const validation =
        validatePdfFile(file);

    if (!validation.valid) {
        window.alert(
            validation.message
        );

        if (fileInput) {
            fileInput.value = "";
        }

        return;
    }


    errorBox.classList.add(
        "hidden"
    );

    results.classList.add(
        "hidden"
    );

    processing.classList.remove(
        "hidden"
    );

    const formData =
        new FormData();

    formData.append(
        "file",
        file
    );

    try {
        const response =
            await fetch(
                "/api/analyze",
                {
                    method: "POST",
                    body: formData
                }
            );

        let payload = {};

        try {
            payload =
                await response.json();
        } catch {
            payload = {};
        }

        if (!response.ok) {
            throw new Error(
                payload.detail ||
                "Document analysis failed."
            );
        }

        renderResults(payload);

    } catch (error) {
        errorBox.textContent =
            error.message ||
            "Unable to analyze document.";

        errorBox.classList.remove(
            "hidden"
        );

    } finally {
        processing.classList.add(
            "hidden"
        );
    }
}


browseButton.addEventListener(
    "click",
    () => fileInput.click()
);


fileInput.addEventListener(
    "change",
    () => {
        const [file] =
            fileInput.files;

        if (file) {
            analyzeFile(file);
        }
    }
);


[
    "dragenter",
    "dragover"
].forEach(
    (eventName) => {
        dropZone.addEventListener(
            eventName,
            (event) => {
                event.preventDefault();

                dropZone.classList.add(
                    "dragover"
                );
            }
        );
    }
);


[
    "dragleave",
    "drop"
].forEach(
    (eventName) => {
        dropZone.addEventListener(
            eventName,
            (event) => {
                event.preventDefault();

                dropZone.classList.remove(
                    "dragover"
                );
            }
        );
    }
);


dropZone.addEventListener(
    "drop",
    (event) => {
        const [file] =
            event.dataTransfer.files;

        if (file) {
            analyzeFile(file);
        }
    }
);


tabs.forEach(
    (tab) => {
        tab.addEventListener(
            "click",
            () => {
                activateTab(
                    tab.dataset.tab
                );
            }
        );
    }
);


newAnalysis.addEventListener(
    "click",
    () => {
        analysisData = null;
        fileInput.value = "";

        results.classList.add(
            "hidden"
        );

        errorBox.classList.add(
            "hidden"
        );

        window.scrollTo({
            top: 0,
            behavior: "smooth"
        });
    }
);
