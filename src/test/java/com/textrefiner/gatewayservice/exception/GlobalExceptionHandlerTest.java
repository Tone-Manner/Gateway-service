package com.textrefiner.gatewayservice.exception;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpStatus;
import org.springframework.mock.http.server.reactive.MockServerHttpRequest;
import org.springframework.mock.web.server.MockServerWebExchange;
import org.springframework.web.server.ResponseStatusException;

import static org.assertj.core.api.Assertions.assertThat;

/** 라우팅 오류의 안내 문구 테스트. */
class GlobalExceptionHandlerTest {

    private final GlobalExceptionHandler handler = new GlobalExceptionHandler();

    private String handle(HttpStatus status) {
        MockServerWebExchange exchange = MockServerWebExchange.from(MockServerHttpRequest.get("/api/v1/ai/refine"));
        handler.handle(exchange, new ResponseStatusException(status, "Unable to find instance for AI-SERVICE")).block();
        assertThat(exchange.getResponse().getStatusCode()).isEqualTo(status);
        return exchange.getResponse().getBodyAsString().block();
    }

    @Test
    @DisplayName("503/504/404는 상태에 맞는 안내를 주고 내부 서비스 이름은 노출하지 않는다")
    void messagesFollowStatus() {
        assertThat(handle(HttpStatus.SERVICE_UNAVAILABLE)).contains("다운되었거나").doesNotContain("AI-SERVICE");
        assertThat(handle(HttpStatus.GATEWAY_TIMEOUT)).contains("지연").doesNotContain("AI-SERVICE");
        assertThat(handle(HttpStatus.NOT_FOUND)).contains("주소를 찾을 수 없습니다");
    }
}
