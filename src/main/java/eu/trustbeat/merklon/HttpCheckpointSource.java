package eu.trustbeat.merklon;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Optional;

/**
 * Fetches the current signed checkpoint note from a merklon log server
 * ({@code GET <baseUrl>/checkpoint}). Used by {@link AnchorAgent}; embedded
 * integrations hand their note text to {@link MerklonAnchor} directly.
 */
final class HttpCheckpointSource {

    private final HttpClient http;
    private final URI checkpointUri;

    HttpCheckpointSource(String baseUrl) {
        this.http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
        this.checkpointUri = URI.create(baseUrl.endsWith("/") ? baseUrl + "checkpoint" : baseUrl + "/checkpoint");
    }

    /**
     * The current checkpoint note, or empty if the log has none yet (HTTP 404 —
     * a freshly started log that has not published its first checkpoint).
     *
     * @throws IOException on connection failure or any other unexpected status
     */
    Optional<String> fetch() throws IOException, InterruptedException {
        HttpRequest req = HttpRequest.newBuilder(checkpointUri).timeout(Duration.ofSeconds(10)).GET().build();
        HttpResponse<String> resp = http.send(req, HttpResponse.BodyHandlers.ofString());
        return switch (resp.statusCode()) {
            case 200 -> Optional.of(resp.body());
            case 404 -> Optional.empty();
            default -> throw new IOException("GET " + checkpointUri + ": HTTP " + resp.statusCode());
        };
    }
}
