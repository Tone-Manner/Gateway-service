package com.textrefiner.gatewayservice.exception;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.webflux.error.ErrorWebExceptionHandler;
import org.springframework.core.annotation.Order;
import org.springframework.core.io.buffer.DataBuffer;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

import java.util.HashMap;
import java.util.Map;

@Slf4j
@Component
@Order(-1) // 스프링의 기본 에러 핸들러보다 우선순위를 높여서 우리가 먼저 가로챔
public class GlobalExceptionHandler implements ErrorWebExceptionHandler {

    // Boot 4의 기본 Jackson은 3.x라 Jackson 2 ObjectMapper 빈이 없으므로 직접 생성한다
    private final ObjectMapper objectMapper = new ObjectMapper();

    @Override
    public Mono<Void> handle(ServerWebExchange exchange, Throwable ex) {
        ServerHttpResponse response = exchange.getResponse();

        // 이미 프론트엔드에게 응답이 출발했다면 처리 불가
        if (response.isCommitted()) {
            return Mono.error(ex);
        }

        // 기본 에러 세팅
        HttpStatus status = HttpStatus.INTERNAL_SERVER_ERROR;
        String errorMessage = "게이트웨이 내부 서버 오류가 발생했습니다.";

        // 스프링 라우팅 관련 에러(404, 503 등)인지 확인
        if (ex instanceof ResponseStatusException responseStatusException) {
            status = (HttpStatus) responseStatusException.getStatusCode();
            errorMessage = messageFor(status);
            // reason에는 대상 서비스 정보가 담길 수 있어 응답에는 넣지 않고 로그로만 남긴다
            if (status.is5xxServerError()) {
                log.error("라우팅 실패. status={}, reason={}", status.value(), responseStatusException.getReason());
            }
        }

        // 타겟 서버(AI 등)가 죽어서 연결을 거부하거나 인스턴스가 없을 때 (503 처리)
        else if (ex instanceof java.net.ConnectException ||
                String.valueOf(ex.getMessage()).contains("Connection refused") ||
                String.valueOf(ex.getMessage()).contains("No instances available")) {
            status = HttpStatus.SERVICE_UNAVAILABLE;
            errorMessage = "현재 연결하려는 서비스가 다운되었거나 응답할 수 없습니다. 잠시 후 다시 시도해주세요.";
            log.error("대상 서비스 연결 실패: {}", ex.getMessage());
        }

        if (status == HttpStatus.INTERNAL_SERVER_ERROR) {
            log.error("게이트웨이에서 처리하지 못한 예외", ex);
        }

        // 1. 응답 헤더 설정 (SON으로)
        response.setStatusCode(status);
        response.getHeaders().setContentType(MediaType.APPLICATION_JSON);

        // 2. 프론트엔드가 파싱하기 편한 JSON 규격 맵핑
        Map<String, Object> errorResponse = new HashMap<>();
        errorResponse.put("status", status.value());
        errorResponse.put("message", errorMessage);
        errorResponse.put("path", exchange.getRequest().getURI().getPath());

        // 3. Map을 JSON 문자열(Byte)로 변환해서 응답에 쏘기
        try {
            byte[] bytes = objectMapper.writeValueAsBytes(errorResponse);
            DataBuffer buffer = response.bufferFactory().wrap(bytes);
            return response.writeWith(Mono.just(buffer));
        } catch (JsonProcessingException e) {
            log.error("JSON 변환 중 에러 발생", e);
            return Mono.error(e);
        }
    }

    private static String messageFor(HttpStatus status) {
        return switch (status) {
            case NOT_FOUND -> "요청하신 주소를 찾을 수 없습니다.";
            case SERVICE_UNAVAILABLE -> "현재 연결하려는 서비스가 다운되었거나 응답할 수 없습니다. 잠시 후 다시 시도해주세요.";
            case GATEWAY_TIMEOUT -> "서비스 응답이 지연되고 있습니다. 잠시 후 다시 시도해주세요.";
            default -> status.is5xxServerError() ? "게이트웨이 내부 서버 오류가 발생했습니다." : "요청을 처리할 수 없습니다.";
        };
    }
}
