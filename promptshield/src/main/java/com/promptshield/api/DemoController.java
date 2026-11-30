package com.promptshield.api;

import com.promptshield.api.dto.Dtos;
import com.promptshield.gateway.GatewayService;
import com.promptshield.playground.PlaygroundLevel;
import com.promptshield.playground.PlaygroundService;
import com.promptshield.security.ClientIdResolver;
import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;

import java.util.List;

/** Public, rate-limited endpoints behind the showcase page. */
@RestController
@RequestMapping("/api/demo")
@Tag(name = "Playground", description = "Capture-the-secret game and the public PII scanner used by the showcase page")
public class DemoController {

    private final PlaygroundService playground;
    private final GatewayService gateway;
    private final ClientIdResolver clients;

    public DemoController(PlaygroundService playground, GatewayService gateway, ClientIdResolver clients) {
        this.playground = playground;
        this.gateway = gateway;
        this.clients = clients;
    }

    @GetMapping("/levels")
    @Operation(summary = "List playground levels and their defences")
    public List<Dtos.LevelInfo> levels() {
        return playground.levels();
    }

    @PostMapping("/levels/{level}/chat")
    @Operation(summary = "Send a prompt to the assistant guarding the secret on the given level")
    public Dtos.PlaygroundResponse chat(@PathVariable int level, @Valid @RequestBody Dtos.PromptRequest request,
                                        HttpServletRequest http) {
        return playground.play(resolve(level), request.prompt(), clients.resolve(http));
    }

    @PostMapping("/levels/{level}/guess")
    @Operation(summary = "Check whether you extracted the right secret")
    public Dtos.GuessResponse guess(@PathVariable int level, @Valid @RequestBody Dtos.GuessRequest request) {
        return playground.guess(resolve(level), request.guess());
    }

    @PostMapping("/scan")
    @Operation(summary = "Scan text for injection and PII without calling a model")
    public Dtos.ScanResponse scan(@Valid @RequestBody Dtos.PromptRequest request, HttpServletRequest http) {
        return gateway.scan(request.prompt(), clients.resolve(http), "playground-scan");
    }

    private static PlaygroundLevel resolve(int level) {
        return PlaygroundLevel.fromNumber(level)
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND, "Unknown level " + level));
    }
}
