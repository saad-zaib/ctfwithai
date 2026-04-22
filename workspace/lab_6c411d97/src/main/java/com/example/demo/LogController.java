package com.example.demo;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.web.bind.annotation.*;

@RestController
public class LogController {
    private static final Logger logger = LoggerFactory.getLogger(LogController.class);

    @GetMapping("/")
    public String home() {
        return "<html><head><style>body { background-color: #1a1a2e; color: #f8f8f2; font-family: Arial, sans-serif; }</style></head><body><div style=\"max-width: 500px; margin: 0 auto; padding: 20px; background: #282a36; border-radius: 8px;\"><h1>Log4j Demo</h1><form method=\"POST\" action=\"/log\"><input type=\"text\" name=\"input\" style=\"width: 100%; padding: 10px; margin: 10px 0; border-radius: 4px; background: #444; color: #f8f8f2; border: none;\"><button type=\"submit\" style=\"background: #6272a4; color: white; padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer;\">Log Input</button></form></div></body></html>";
    }

    @PostMapping("/log")
    public String logInput(@RequestParam String input) {
        logger.info(input); // VULNERABLE: version_based (Log4j 2.14.1 logs user input directly)
        return "Logged: " + input;
    }
}