package com.textrefiner.gatewayservice.filter;

import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.cloud.gateway.filter.GatewayFilter;
import org.springframework.cloud.gateway.filter.factory.AbstractGatewayFilterFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.http.server.reactive.ServerHttpResponse;
import org.springframework.stereotype.Component;
import reactor.core.publisher.Mono;

import javax.crypto.SecretKey;
import java.util.List;

@Slf4j
@Component
public class JwtAuthenticationFilter extends AbstractGatewayFilterFactory<JwtAuthenticationFilter.Config> {

    private static final String USER_EMAIL_HEADER = "X-User-Email";

    private final SecretKey secretKey;

    private final List<String> excludedPaths = List.of(
            "/api/v1/auth/login",
            "/api/v1/auth/signup",
            "/api/v1/users/test",   // 오늘 막혔던 테스트 API
            "/v3/api-docs"          // 스웨거 문서
    );

    // application.yml에서 시크릿 키를 불러와서 암호화 키로 변환
    public JwtAuthenticationFilter(@Value("${jwt.secret}") String secret) {
        super(Config.class);
        byte[] keyBytes = secret.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        this.secretKey = Keys.hmacShaKeyFor(keyBytes);
    }

    public static class Config {
        // 필터에 필요한 설정값이 있다면 여기에 추가 (지금은 비워둬도 됨)
    }

    @Override
    public GatewayFilter apply(Config config) {
        return (exchange, chain) -> {
            ServerHttpRequest request = exchange.getRequest();
            String path = request.getURI().getPath();

            // 클라이언트가 보낸 X-User-Email 헤더는 위조 가능하므로 항상 제거한다
            ServerHttpRequest sanitized = request.mutate()
                    .headers(h -> h.remove(USER_EMAIL_HEADER))
                    .build();

            boolean isExcluded = excludedPaths.stream().anyMatch(path::startsWith);

            if (isExcluded) {
                return chain.filter(exchange.mutate().request(sanitized).build());
            }

            // 1. Authorization 헤더가 있는지 확인
            String authorizationHeader = request.getHeaders().getFirst(HttpHeaders.AUTHORIZATION);
            if (authorizationHeader == null) {
                return onError(exchange, "No Authorization header", HttpStatus.UNAUTHORIZED);
            }

            // 2. 헤더에서 토큰 문자열 추출 (Bearer ... )
            String token = authorizationHeader.replace("Bearer ", "");

            // 3. 토큰 검증
            String email;
            try {
                email = Jwts.parserBuilder()
                        .setSigningKey(secretKey)
                        .build()
                        .parseClaimsJws(token)
                        .getBody()
                        .getSubject();
            } catch (Exception e) {
                log.error("JWT Validation Error: {}", e.getMessage());
                return onError(exchange, "JWT token is not valid", HttpStatus.UNAUTHORIZED);
            }

            // 검증된 이메일을 헤더로 전달하여 하위 서비스가 토큰을 직접 파싱하지 않도록 한다
            ServerHttpRequest authenticated = sanitized.mutate()
                    .header(USER_EMAIL_HEADER, email)
                    .build();
            return chain.filter(exchange.mutate().request(authenticated).build());
        };
    }

    // 에러 발생 시 401 응답을 내려주는 헬퍼 메서드
    private Mono<Void> onError(org.springframework.web.server.ServerWebExchange exchange, String err, HttpStatus httpStatus) {
        ServerHttpResponse response = exchange.getResponse();
        response.setStatusCode(httpStatus);
        log.error(err);
        return response.setComplete();
    }
}