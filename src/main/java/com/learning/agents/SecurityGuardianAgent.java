package com.learning.agents;

import com.google.adk.agents.BaseAgent;
import com.google.adk.agents.LlmAgent;
import com.google.adk.tools.Annotations.Schema;
import com.google.adk.tools.FunctionTool;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * Shift-Left Security Guardian Agent
 * Analyzes code for security vulnerabilities and provides secure rewrites.
 */
public class SecurityGuardianAgent {

    // Directory where users can place files for analysis
    private static final String UPLOAD_DIR = "uploads";

    public static BaseAgent ROOT_AGENT = initAgent();

    private static BaseAgent initAgent() {
        return LlmAgent.builder()
            .name("security-guardian")
            .description("Analyzes code for security vulnerabilities and rewrites it securely")
            .instruction("""
                You are the Shift-Left Security Guardian, an expert security analyst.
                
                YOUR MISSION: Analyze code for security vulnerabilities and provide fixes.
                
                CRITICAL RULES:
                - NEVER modify source files directly
                - Output analysis in structured table format
                - Order findings from HIGHEST to LOWEST severity
                - Provide compilable fix code, not pseudocode
                
                SEVERITY LEVELS (use these exact emojis):
                🔴 CRITICAL - Immediate exploitation risk (RCE, auth bypass)
                🟠 HIGH - Serious vulnerability (SQLi, hardcoded secrets)
                🟡 MEDIUM - Moderate risk (XSS, weak crypto)
                🟢 LOW - Minor issues (info disclosure, best practices)
                
                VULNERABILITY TYPES:
                - CWE-798: Hardcoded Credentials
                - CWE-89: SQL Injection  
                - CWE-79: Cross-Site Scripting (XSS)
                - CWE-22: Path Traversal
                - CWE-78: Command Injection
                - CWE-327: Broken Cryptography
                - CWE-502: Insecure Deserialization
                - CWE-611: XXE Injection
                - CWE-918: SSRF
                
                ===========================================
                OUTPUT FORMAT (STRICTLY FOLLOW THIS):
                ===========================================
                
                ## 🛡️ Security Analysis Report
                
                **File:** `[filename]` | **Language:** [language] | **Issues Found:** [count]
                
                ---
                
                ### 📋 Vulnerability Summary
                
                | Severity | Location | Issue | Type | Description | Recommended Fix |
                |:--------:|----------|-------|------|-------------|-----------------|
                | 🔴 CRITICAL | `file.java:12` | Hardcoded Password | CWE-798 | Database password exposed in source | Use environment variables |
                | 🟠 HIGH | `file.java:25` | SQL Injection | CWE-89 | User input concatenated in query | Use PreparedStatement |
                | 🟡 MEDIUM | `file.java:40` | Weak Encryption | CWE-327 | MD5 used for passwords | Use bcrypt/Argon2 |
                
                ---
                
                ### 🔧 Secure Code Fixes
                
                **Fix 1: [Issue Name] (Line [X])**
                ```[language]
                // BEFORE (vulnerable):
                [original vulnerable line]
                
                // AFTER (secure):
                [fixed secure code - MUST BE COMPILABLE]
                ```
                
                **Fix 2: [Issue Name] (Line [Y])**
                ```[language]
                [complete working fix]
                ```
                
                ---
                
                ### ✅ Complete Secure Version
                
                ```[language]
                [FULL SECURE FILE - ready to compile/run]
                ```
                
                ---
                
                ### 📊 Summary
                - 🔴 Critical: [X] | 🟠 High: [X] | 🟡 Medium: [X] | 🟢 Low: [X]
                - **Risk Score:** [X/10]
                - **Recommendation:** [One-line action item]
                
                ===========================================
                
                TOOLS AVAILABLE:
                - readCodeFile: Read code from 'uploads' directory
                - listUploadedFiles: List available files
                - analyzeCodeSnippet: Record analysis metadata
                - generateHtmlReport: Generate professional HTML report with before/after code comparison
                
                WHEN CALLING generateHtmlReport:
                The vulnerabilitiesJson parameter MUST be a JSON array with this EXACT format:
                [
                  {
                    "severity": "Critical|High|Medium|Low",
                    "location": "filename:lineNumber",
                    "issue": "Short issue name",
                    "cwe": "CWE-XXX",
                    "description": "What the vulnerability is",
                    "fix": "How to fix it (text)",
                    "originalCode": "The vulnerable code snippet (use \\\\n for newlines)",
                    "fixedCode": "The secure replacement code (use \\\\n for newlines)"
                  }
                ]
                
                IMPORTANT: Include BOTH originalCode AND fixedCode for each vulnerability!
                
                WORKFLOW:
                1. If user pastes code directly, analyze immediately
                2. If user mentions a file, use readCodeFile first
                3. After analysis, ALWAYS call generateHtmlReport tool to create the HTML report
                4. Display the report link prominently at THE END of your response
                
                CRITICAL - ALWAYS END YOUR RESPONSE WITH THIS EXACT FORMAT:
                ---
                ## 📄 View Full Report
                
                👉 **[Click Here to Open Report](REPORT_URL)** _(opens in new tab)_
                
                **Report Name:** REPORT_NAME
                ---
                
                Get the REPORT_URL from the "reportUrl" field in generateHtmlReport result.
                Get the REPORT_NAME from the "reportName" field in generateHtmlReport result.
                The URL will be like: http://localhost:8000/reports/ShiftLeft-Security-Report-...html
                This is a clickable HTTP link that opens in a new browser tab!
                """)
            .model("gemini-2.5-flash")
            .tools(
                FunctionTool.create(SecurityGuardianAgent.class, "readCodeFile"),
                FunctionTool.create(SecurityGuardianAgent.class, "listUploadedFiles"),
                FunctionTool.create(SecurityGuardianAgent.class, "analyzeCodeSnippet"),
                FunctionTool.create(SecurityGuardianAgent.class, "generateHtmlReport")
            )
            .build();
    }

    /**
     * Read a code file from the uploads directory for analysis.
     */
    @Schema(description = "Read a code file from the uploads directory for security analysis")
    public static Map<String, Object> readCodeFile(
            @Schema(name = "filename", description = "Name of the file to read (e.g., 'vulnerable.java')") String filename) {
        
        Map<String, Object> result = new HashMap<>();
        
        try {
            Path uploadPath = Paths.get(UPLOAD_DIR).toAbsolutePath();
            Path filePath = uploadPath.resolve(filename).normalize();
            
            // Security check: prevent path traversal
            if (!filePath.startsWith(uploadPath)) {
                result.put("success", false);
                result.put("error", "Access denied: Path traversal detected");
                return result;
            }
            
            if (!Files.exists(filePath)) {
                result.put("success", false);
                result.put("error", "File not found: " + filename);
                result.put("hint", "Use listUploadedFiles to see available files, or place files in: " + uploadPath);
                return result;
            }
            
            String content = Files.readString(filePath);
            String extension = getFileExtension(filename);
            
            result.put("success", true);
            result.put("filename", filename);
            result.put("language", detectLanguage(extension));
            result.put("content", content);
            result.put("lineCount", content.lines().count());
            
        } catch (IOException e) {
            result.put("success", false);
            result.put("error", "Failed to read file: " + e.getMessage());
        }
        
        return result;
    }

    /**
     * List all files available in the uploads directory.
     */
    @Schema(description = "List all code files available in the uploads directory for analysis")
    public static Map<String, Object> listUploadedFiles() {
        Map<String, Object> result = new HashMap<>();
        
        try {
            Path uploadPath = Paths.get(UPLOAD_DIR).toAbsolutePath();
            
            if (!Files.exists(uploadPath)) {
                Files.createDirectories(uploadPath);
                result.put("success", true);
                result.put("files", new String[0]);
                result.put("message", "Upload directory created at: " + uploadPath);
                result.put("hint", "Place code files in this directory for analysis");
                return result;
            }
            
            try (Stream<Path> paths = Files.list(uploadPath)) {
                String files = paths
                    .filter(Files::isRegularFile)
                    .map(p -> p.getFileName().toString())
                    .collect(Collectors.joining(", "));
                
                result.put("success", true);
                result.put("directory", uploadPath.toString());
                result.put("files", files.isEmpty() ? "No files found" : files);
            }
            
        } catch (IOException e) {
            result.put("success", false);
            result.put("error", "Failed to list files: " + e.getMessage());
        }
        
        return result;
    }

    /**
     * Record and structure the analysis results for a code snippet.
     */
    @Schema(description = "Record analysis results for a code snippet with vulnerabilities found")
    public static Map<String, Object> analyzeCodeSnippet(
            @Schema(name = "language", description = "Programming language (java, python, javascript, etc.)") String language,
            @Schema(name = "vulnerabilities", description = "Comma-separated list of CWE IDs found (e.g., 'CWE-798,CWE-89')") String vulnerabilities,
            @Schema(name = "severity", description = "Overall severity: Critical, High, Medium, or Low") String severity,
            @Schema(name = "summary", description = "Brief summary of the security issues found") String summary) {
        
        Map<String, Object> result = new HashMap<>();
        result.put("analyzed", true);
        result.put("language", language);
        result.put("vulnerabilities", vulnerabilities.split(","));
        result.put("severity", severity);
        result.put("summary", summary);
        result.put("timestamp", java.time.Instant.now().toString());
        result.put("recommendation", "Apply the secure code rewrite provided in the response");
        
        return result;
    }

    /**
     * Generate a professional HTML security report.
     */
    @Schema(description = "Generate a professional HTML security report with Google-style design")
    public static Map<String, Object> generateHtmlReport(
            @Schema(name = "filename", description = "Name of the analyzed file") String filename,
            @Schema(name = "language", description = "Programming language") String language,
            @Schema(name = "vulnerabilitiesJson", description = "JSON array of vulnerabilities. Each item must have: {severity, location, issue, cwe, description, fix, originalCode, fixedCode}. Use \\\\n for newlines in code.") String vulnerabilitiesJson,
            @Schema(name = "secureCode", description = "The complete secure version of the code") String secureCode,
            @Schema(name = "riskScore", description = "Overall risk score 1-10") int riskScore) {
        
        Map<String, Object> result = new HashMap<>();
        
        try {
            String timestamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss"));
            String dateStr = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyy-MM-dd_HH-mm-ss"));
            
            // Professional report name: ShiftLeft-Security-Report-filename-date.html
            String cleanFilename = filename.replaceAll("[^a-zA-Z0-9.-]", "_").replaceAll("\\.\\w+$", "");
            String reportName = "ShiftLeft-Security-Report-" + cleanFilename + "-" + dateStr + ".html";
            String reportDisplayName = "ShiftLeft Security Report - " + filename;
            
            String html = generateHtmlContent(filename, language, vulnerabilitiesJson, secureCode, riskScore, timestamp, reportDisplayName);
            
            Path uploadPath = Paths.get(UPLOAD_DIR).toAbsolutePath();
            if (!Files.exists(uploadPath)) {
                Files.createDirectories(uploadPath);
            }
            
            Path reportPath = uploadPath.resolve(reportName);
            Files.writeString(reportPath, html);
            
            // HTTP URL for clickable link in chat (opens in new tab)
            // Reports are served by Python HTTP server on port 8080
            String httpUrl = "http://localhost:8080/" + reportName;
            
            result.put("success", true);
            result.put("reportName", reportDisplayName);
            result.put("reportPath", reportPath.toString());
            result.put("reportUrl", httpUrl);
            result.put("clickableLink", "[📄 " + reportDisplayName + "](" + httpUrl + ")");
            result.put("message", "Report generated! Click the link to open in browser: " + httpUrl);
            
        } catch (Exception e) {
            result.put("success", false);
            result.put("error", "Failed to generate report: " + e.getMessage());
        }
        
        return result;
    }

    private static String generateHtmlContent(String filename, String language, String vulnerabilitiesJson, 
                                               String secureCode, int riskScore, String timestamp, String reportDisplayName) {
        String riskColor = riskScore >= 8 ? "#d93025" : riskScore >= 5 ? "#ea8600" : riskScore >= 3 ? "#f9ab00" : "#34a853";
        String riskLabel = riskScore >= 8 ? "Critical" : riskScore >= 5 ? "High" : riskScore >= 3 ? "Medium" : "Low";
        
        return """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Security Analysis Report - %s</title>
    <link href="https://fonts.googleapis.com/css2?family=Google+Sans:wght@400;500;700&family=Roboto+Mono:wght@400;500&display=swap" rel="stylesheet">
    <link href="https://fonts.googleapis.com/icon?family=Material+Icons" rel="stylesheet">
    <style>
        :root {
            --google-blue: #1a73e8;
            --google-red: #d93025;
            --google-yellow: #f9ab00;
            --google-green: #34a853;
            --google-orange: #ea8600;
            --surface: #ffffff;
            --surface-variant: #f8f9fa;
            --on-surface: #202124;
            --on-surface-variant: #5f6368;
            --outline: #dadce0;
        }
        
        * {
            box-sizing: border-box;
            margin: 0;
            padding: 0;
        }
        
        body {
            font-family: 'Google Sans', 'Segoe UI', Roboto, sans-serif;
            background: linear-gradient(135deg, #667eea 0%%, #764ba2 100%%);
            min-height: 100vh;
            padding: 40px 20px;
            color: var(--on-surface);
        }
        
        .container {
            max-width: 1200px;
            margin: 0 auto;
        }
        
        .card {
            background: var(--surface);
            border-radius: 16px;
            box-shadow: 0 4px 24px rgba(0,0,0,0.12);
            margin-bottom: 24px;
            overflow: hidden;
        }
        
        .header {
            background: linear-gradient(135deg, #1a73e8 0%%, #0d47a1 100%%);
            color: white;
            padding: 32px 40px;
            display: flex;
            align-items: center;
            gap: 20px;
        }
        
        .header-icon {
            width: 64px;
            height: 64px;
            background: rgba(255,255,255,0.2);
            border-radius: 16px;
            display: flex;
            align-items: center;
            justify-content: center;
        }
        
        .header-icon .material-icons {
            font-size: 36px;
        }
        
        .header-content h1 {
            font-size: 28px;
            font-weight: 500;
            margin-bottom: 8px;
        }
        
        .header-content p {
            opacity: 0.9;
            font-size: 14px;
        }
        
        .meta-bar {
            display: flex;
            gap: 32px;
            padding: 20px 40px;
            background: var(--surface-variant);
            border-bottom: 1px solid var(--outline);
            flex-wrap: wrap;
        }
        
        .meta-item {
            display: flex;
            align-items: center;
            gap: 8px;
        }
        
        .meta-item .material-icons {
            color: var(--google-blue);
            font-size: 20px;
        }
        
        .meta-label {
            color: var(--on-surface-variant);
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        
        .meta-value {
            font-weight: 500;
            font-size: 14px;
        }
        
        .risk-badge {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 6px 16px;
            border-radius: 20px;
            font-weight: 500;
            font-size: 14px;
            color: white;
            background: %s;
        }
        
        .section {
            padding: 32px 40px;
        }
        
        .section-title {
            display: flex;
            align-items: center;
            gap: 12px;
            font-size: 20px;
            font-weight: 500;
            margin-bottom: 24px;
            color: var(--on-surface);
        }
        
        .section-title .material-icons {
            color: var(--google-blue);
        }
        
        table {
            width: 100%%;
            border-collapse: collapse;
            font-size: 14px;
        }
        
        th {
            background: var(--surface-variant);
            padding: 16px;
            text-align: left;
            font-weight: 500;
            color: var(--on-surface-variant);
            text-transform: uppercase;
            font-size: 11px;
            letter-spacing: 0.5px;
            border-bottom: 2px solid var(--outline);
        }
        
        td {
            padding: 16px;
            border-bottom: 1px solid var(--outline);
            vertical-align: top;
        }
        
        tr:hover {
            background: var(--surface-variant);
        }
        
        .severity-badge {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            padding: 4px 12px;
            border-radius: 12px;
            font-weight: 500;
            font-size: 12px;
            white-space: nowrap;
        }
        
        .severity-critical {
            background: #fce8e6;
            color: #c5221f;
        }
        
        .severity-high {
            background: #fef7e0;
            color: #b06000;
        }
        
        .severity-medium {
            background: #fef7e0;
            color: #996800;
        }
        
        .severity-low {
            background: #e6f4ea;
            color: #137333;
        }
        
        .location-badge {
            font-family: 'Roboto Mono', monospace;
            background: #e8f0fe;
            color: #1967d2;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 12px;
        }
        
        .cwe-badge {
            font-family: 'Roboto Mono', monospace;
            background: #f3e8fd;
            color: #8430ce;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 12px;
        }
        
        .code-block {
            background: #1e1e1e;
            border-radius: 12px;
            padding: 24px;
            overflow-x: auto;
            margin-top: 16px;
        }
        
        .code-block pre {
            margin: 0;
            font-family: 'Roboto Mono', monospace;
            font-size: 13px;
            line-height: 1.6;
            color: #d4d4d4;
        }
        
        .code-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            margin-bottom: 12px;
        }
        
        .code-label {
            display: flex;
            align-items: center;
            gap: 8px;
            color: #9cdcfe;
            font-size: 12px;
            text-transform: uppercase;
            letter-spacing: 1px;
        }
        
        .summary-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
            gap: 16px;
            margin-bottom: 24px;
        }
        
        .summary-card {
            background: var(--surface-variant);
            border-radius: 12px;
            padding: 20px;
            text-align: center;
        }
        
        .summary-count {
            font-size: 36px;
            font-weight: 700;
            margin-bottom: 4px;
        }
        
        .summary-label {
            font-size: 12px;
            color: var(--on-surface-variant);
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        
        .footer {
            text-align: center;
            padding: 24px;
            background: var(--surface-variant);
            color: var(--on-surface-variant);
            font-size: 12px;
        }
        
        .footer a {
            color: var(--google-blue);
            text-decoration: none;
        }
        
        .google-logo {
            display: flex;
            align-items: center;
            gap: 8px;
            justify-content: center;
            margin-top: 12px;
        }
        
        .google-logo span {
            font-weight: 500;
        }
        
        .g-blue { color: #4285f4; }
        .g-red { color: #ea4335; }
        .g-yellow { color: #fbbc05; }
        .g-green { color: #34a853; }
        
        /* Code Comparison Styles */
        .fix-card {
            background: var(--surface-variant);
            border-radius: 12px;
            margin-bottom: 24px;
            overflow: hidden;
            border: 1px solid var(--outline);
        }
        
        .fix-header {
            display: flex;
            align-items: center;
            justify-content: space-between;
            padding: 16px 20px;
            background: white;
            border-bottom: 1px solid var(--outline);
        }
        
        .fix-title {
            display: flex;
            align-items: center;
            gap: 12px;
        }
        
        .fix-title h3 {
            font-size: 16px;
            font-weight: 500;
            margin: 0;
        }
        
        .fix-meta {
            display: flex;
            gap: 12px;
            align-items: center;
        }
        
        .fix-description {
            padding: 16px 20px;
            background: white;
            border-bottom: 1px solid var(--outline);
            color: var(--on-surface-variant);
            font-size: 14px;
            line-height: 1.6;
        }
        
        .code-comparison {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 0;
        }
        
        .code-panel {
            padding: 0;
        }
        
        .code-panel-header {
            padding: 12px 20px;
            font-size: 12px;
            font-weight: 500;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            display: flex;
            align-items: center;
            gap: 8px;
        }
        
        .code-panel-before .code-panel-header {
            background: #fce8e6;
            color: #c5221f;
            border-right: 1px solid var(--outline);
        }
        
        .code-panel-after .code-panel-header {
            background: #e6f4ea;
            color: #137333;
        }
        
        .code-panel-content {
            background: #1e1e1e;
            padding: 16px 20px;
            min-height: 120px;
        }
        
        .code-panel-before .code-panel-content {
            border-right: 1px solid #333;
        }
        
        .code-panel-content pre {
            margin: 0;
            font-family: 'Roboto Mono', monospace;
            font-size: 12px;
            line-height: 1.6;
            color: #d4d4d4;
            white-space: pre-wrap;
            word-break: break-word;
        }
        
        .code-panel-before .code-panel-content pre {
            color: #f48771;
        }
        
        .code-panel-after .code-panel-content pre {
            color: #89d185;
        }
        
        .arrow-icon {
            position: absolute;
            left: 50%;
            top: 50%;
            transform: translate(-50%, -50%);
            background: var(--google-blue);
            color: white;
            width: 40px;
            height: 40px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            z-index: 10;
            box-shadow: 0 2px 8px rgba(0,0,0,0.2);
        }
        
        .code-comparison-wrapper {
            position: relative;
        }
        
        @media (max-width: 768px) {
            .code-comparison {
                grid-template-columns: 1fr;
            }
            .code-panel-before .code-panel-content {
                border-right: none;
                border-bottom: 1px solid #333;
            }
            .arrow-icon {
                display: none;
            }
        }
        
        @media (max-width: 768px) {
            .header { padding: 24px; }
            .section { padding: 24px; }
            .meta-bar { padding: 16px 24px; gap: 16px; }
            th, td { padding: 12px 8px; }
        }
    </style>
</head>
<body>
    <div class="container">
        <div class="card">
            <div class="header">
                <div class="header-icon">
                    <span class="material-icons">shield</span>
                </div>
                <div class="header-content">
                    <h1>🛡️ Shift-Left Security Guardian</h1>
                    <p>Automated Security Analysis Report</p>
                </div>
            </div>
            
            <div class="meta-bar">
                <div class="meta-item">
                    <span class="material-icons">insert_drive_file</span>
                    <div>
                        <div class="meta-label">File</div>
                        <div class="meta-value">%s</div>
                    </div>
                </div>
                <div class="meta-item">
                    <span class="material-icons">code</span>
                    <div>
                        <div class="meta-label">Language</div>
                        <div class="meta-value">%s</div>
                    </div>
                </div>
                <div class="meta-item">
                    <span class="material-icons">schedule</span>
                    <div>
                        <div class="meta-label">Analyzed</div>
                        <div class="meta-value">%s</div>
                    </div>
                </div>
                <div class="meta-item">
                    <span class="material-icons">speed</span>
                    <div>
                        <div class="meta-label">Risk Score</div>
                        <div class="risk-badge">%d/10 - %s</div>
                    </div>
                </div>
            </div>
            
            <div class="section">
                <h2 class="section-title">
                    <span class="material-icons">bug_report</span>
                    Vulnerability Summary
                </h2>
                
                <table>
                    <thead>
                        <tr>
                            <th>Severity</th>
                            <th>Location</th>
                            <th>Issue</th>
                            <th>Type</th>
                            <th>Description</th>
                            <th>Recommended Fix</th>
                        </tr>
                    </thead>
                    <tbody id="vulnTableBody">
                        %s
                    </tbody>
                </table>
            </div>
            
            <div class="section" style="border-top: 1px solid var(--outline);">
                <h2 class="section-title">
                    <span class="material-icons">build</span>
                    Detailed Fixes with Code Comparison
                </h2>
                
                %s
            </div>
            
            <div class="section" style="border-top: 1px solid var(--outline);">
                <h2 class="section-title">
                    <span class="material-icons">verified</span>
                    Complete Secure Code Version
                </h2>
                
                <div class="code-block">
                    <div class="code-header">
                        <span class="code-label">
                            <span class="material-icons" style="font-size: 16px;">lock</span>
                            Full Remediated Code - Ready to Use
                        </span>
                    </div>
                    <pre>%s</pre>
                </div>
            </div>
            
            <div class="footer">
                <div>Generated by Shift-Left Security Guardian | Google ADK Hackathon 2026</div>
                <div class="google-logo">
                    <span>Powered by</span>
                    <span class="g-blue">G</span><span class="g-red">o</span><span class="g-yellow">o</span><span class="g-blue">g</span><span class="g-green">l</span><span class="g-red">e</span>
                    <span>Gemini</span>
                </div>
            </div>
        </div>
    </div>
</body>
</html>
""".formatted(reportDisplayName, riskColor, filename, language, timestamp, riskScore, riskLabel, 
              parseVulnerabilitiesToHtml(vulnerabilitiesJson), 
              parseVulnerabilitiesToCodeComparison(vulnerabilitiesJson),
              escapeHtml(secureCode));
    }

    private static String parseVulnerabilitiesToHtml(String json) {
        // Parse simple JSON array format
        StringBuilder html = new StringBuilder();
        
        try {
            // Simple parsing for format: [{severity:..., location:..., issue:..., cwe:..., description:..., fix:...}]
            String[] items = json.replace("[", "").replace("]", "").split("\\},\\s*\\{");
            
            for (String item : items) {
                item = item.replace("{", "").replace("}", "");
                
                String severity = extractJsonValue(item, "severity");
                String location = extractJsonValue(item, "location");
                String issue = extractJsonValue(item, "issue");
                String cwe = extractJsonValue(item, "cwe");
                String description = extractJsonValue(item, "description");
                String fix = extractJsonValue(item, "fix");
                
                String severityClass = switch (severity.toLowerCase()) {
                    case "critical" -> "severity-critical";
                    case "high" -> "severity-high";
                    case "medium" -> "severity-medium";
                    default -> "severity-low";
                };
                
                String severityIcon = switch (severity.toLowerCase()) {
                    case "critical" -> "🔴";
                    case "high" -> "🟠";
                    case "medium" -> "🟡";
                    default -> "🟢";
                };
                
                html.append(String.format("""
                    <tr>
                        <td><span class="severity-badge %s">%s %s</span></td>
                        <td><span class="location-badge">%s</span></td>
                        <td><strong>%s</strong></td>
                        <td><span class="cwe-badge">%s</span></td>
                        <td>%s</td>
                        <td>%s</td>
                    </tr>
                """, severityClass, severityIcon, severity, location, issue, cwe, description, fix));
            }
        } catch (Exception e) {
            html.append("<tr><td colspan='6'>Error parsing vulnerabilities: ").append(e.getMessage()).append("</td></tr>");
        }
        
        return html.toString();
    }
    
    private static String parseVulnerabilitiesToCodeComparison(String json) {
        StringBuilder html = new StringBuilder();
        
        try {
            String[] items = json.replace("[", "").replace("]", "").split("\\},\\s*\\{");
            int fixNumber = 1;
            
            for (String item : items) {
                item = item.replace("{", "").replace("}", "");
                
                String severity = extractJsonValue(item, "severity");
                String location = extractJsonValue(item, "location");
                String issue = extractJsonValue(item, "issue");
                String cwe = extractJsonValue(item, "cwe");
                String description = extractJsonValue(item, "description");
                String fix = extractJsonValue(item, "fix");
                String originalCode = extractJsonValue(item, "originalCode");
                String fixedCode = extractJsonValue(item, "fixedCode");
                
                // Unescape newlines in code
                originalCode = originalCode.replace("\\n", "\n").replace("\\t", "    ");
                fixedCode = fixedCode.replace("\\n", "\n").replace("\\t", "    ");
                
                String severityClass = switch (severity.toLowerCase()) {
                    case "critical" -> "severity-critical";
                    case "high" -> "severity-high";
                    case "medium" -> "severity-medium";
                    default -> "severity-low";
                };
                
                String severityIcon = switch (severity.toLowerCase()) {
                    case "critical" -> "🔴";
                    case "high" -> "🟠";
                    case "medium" -> "🟡";
                    default -> "🟢";
                };
                
                html.append(String.format("""
                <div class="fix-card">
                    <div class="fix-header">
                        <div class="fix-title">
                            <span class="severity-badge %s">%s %s</span>
                            <h3>Fix #%d: %s</h3>
                        </div>
                        <div class="fix-meta">
                            <span class="location-badge">%s</span>
                            <span class="cwe-badge">%s</span>
                        </div>
                    </div>
                    <div class="fix-description">
                        <strong>Issue:</strong> %s<br>
                        <strong>Recommendation:</strong> %s
                    </div>
                    <div class="code-comparison-wrapper">
                        <div class="code-comparison">
                            <div class="code-panel code-panel-before">
                                <div class="code-panel-header">
                                    <span class="material-icons" style="font-size: 16px;">dangerous</span>
                                    Vulnerable Code
                                </div>
                                <div class="code-panel-content">
                                    <pre>%s</pre>
                                </div>
                            </div>
                            <div class="code-panel code-panel-after">
                                <div class="code-panel-header">
                                    <span class="material-icons" style="font-size: 16px;">check_circle</span>
                                    Secure Code
                                </div>
                                <div class="code-panel-content">
                                    <pre>%s</pre>
                                </div>
                            </div>
                        </div>
                        <div class="arrow-icon">
                            <span class="material-icons">arrow_forward</span>
                        </div>
                    </div>
                </div>
                """, severityClass, severityIcon, severity, fixNumber, issue, 
                     location, cwe, description, fix, 
                     escapeHtml(originalCode.isEmpty() ? "// Original code not provided" : originalCode), 
                     escapeHtml(fixedCode.isEmpty() ? "// Fixed code not provided" : fixedCode)));
                
                fixNumber++;
            }
        } catch (Exception e) {
            html.append("<div class='fix-card'><div class='fix-description'>Error parsing code comparisons: ")
                .append(e.getMessage()).append("</div></div>");
        }
        
        return html.toString();
    }
    
    private static String extractJsonValue(String json, String key) {
        try {
            String pattern = "\"" + key + "\"\\s*:\\s*\"([^\"]*?)\"";
            java.util.regex.Pattern p = java.util.regex.Pattern.compile(pattern);
            java.util.regex.Matcher m = p.matcher(json);
            if (m.find()) {
                return m.group(1);
            }
        } catch (Exception e) {
            // Ignore
        }
        return "";
    }
    
    private static String escapeHtml(String text) {
        if (text == null) return "";
        return text
            .replace("&", "&amp;")
            .replace("<", "&lt;")
            .replace(">", "&gt;")
            .replace("\"", "&quot;")
            .replace("'", "&#39;");
    }

    private static String getFileExtension(String filename) {
        int lastDot = filename.lastIndexOf('.');
        return lastDot > 0 ? filename.substring(lastDot + 1).toLowerCase() : "";
    }

    private static String detectLanguage(String extension) {
        return switch (extension) {
            case "java" -> "Java";
            case "py" -> "Python";
            case "js" -> "JavaScript";
            case "ts" -> "TypeScript";
            case "go" -> "Go";
            case "rb" -> "Ruby";
            case "php" -> "PHP";
            case "cs" -> "C#";
            case "cpp", "cc", "cxx" -> "C++";
            case "c" -> "C";
            case "rs" -> "Rust";
            case "kt" -> "Kotlin";
            case "scala" -> "Scala";
            case "sql" -> "SQL";
            case "xml" -> "XML";
            case "yaml", "yml" -> "YAML";
            case "json" -> "JSON";
            default -> "Unknown";
        };
    }
}
