package com.learning.agents;

import org.springframework.core.io.FileSystemResource;
import org.springframework.core.io.Resource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.Stream;

/**
 * REST Controller to serve security reports via HTTP.
 * This makes report links clickable in the chat interface.
 */
@RestController
@RequestMapping("/reports")
public class ReportController {

    private static final String UPLOAD_DIR = "uploads";

    /**
     * Serve an HTML report file.
     * URL: GET /reports/{filename}
     */
    @GetMapping("/{filename}")
    public ResponseEntity<Resource> getReport(@PathVariable String filename) {
        try {
            Path uploadPath = Paths.get(UPLOAD_DIR).toAbsolutePath();
            Path filePath = uploadPath.resolve(filename).normalize();
            
            // Security check: prevent path traversal
            if (!filePath.startsWith(uploadPath)) {
                return ResponseEntity.badRequest().build();
            }
            
            if (!Files.exists(filePath)) {
                return ResponseEntity.notFound().build();
            }
            
            Resource resource = new FileSystemResource(filePath);
            
            return ResponseEntity.ok()
                .header(HttpHeaders.CONTENT_TYPE, MediaType.TEXT_HTML_VALUE)
                .header(HttpHeaders.CACHE_CONTROL, "no-cache")
                .body(resource);
                
        } catch (Exception e) {
            return ResponseEntity.internalServerError().build();
        }
    }

    /**
     * List all available reports.
     * URL: GET /reports
     */
    @GetMapping
    public ResponseEntity<List<ReportInfo>> listReports() {
        try {
            Path uploadPath = Paths.get(UPLOAD_DIR).toAbsolutePath();
            
            if (!Files.exists(uploadPath)) {
                return ResponseEntity.ok(List.of());
            }
            
            try (Stream<Path> paths = Files.list(uploadPath)) {
                List<ReportInfo> reports = paths
                    .filter(Files::isRegularFile)
                    .filter(p -> p.toString().endsWith(".html"))
                    .map(p -> new ReportInfo(
                        p.getFileName().toString(),
                        "/reports/" + p.getFileName().toString(),
                        getFileSize(p),
                        getLastModified(p)
                    ))
                    .sorted((a, b) -> b.lastModified().compareTo(a.lastModified()))
                    .collect(Collectors.toList());
                
                return ResponseEntity.ok(reports);
            }
            
        } catch (IOException e) {
            return ResponseEntity.internalServerError().build();
        }
    }

    private String getFileSize(Path path) {
        try {
            long bytes = Files.size(path);
            if (bytes < 1024) return bytes + " B";
            if (bytes < 1024 * 1024) return (bytes / 1024) + " KB";
            return (bytes / (1024 * 1024)) + " MB";
        } catch (IOException e) {
            return "Unknown";
        }
    }

    private String getLastModified(Path path) {
        try {
            return Files.getLastModifiedTime(path).toString();
        } catch (IOException e) {
            return "Unknown";
        }
    }

    public record ReportInfo(String name, String url, String size, String lastModified) {}
}
