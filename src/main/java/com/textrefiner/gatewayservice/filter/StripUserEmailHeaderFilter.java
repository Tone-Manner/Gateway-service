package com.textrefiner.gatewayservice.filter;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.server.reactive.ServerHttpRequest;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * 모든 라우트에서 클라이언트가 보낸 X-User-Email 헤더를 가장 먼저 제거한다.
 * 이 헤더는 {@link JwtAuthenticationFilter}가 검증 후에만 주입해야 하므로,
 * 새 라우트에서 JWT 필터를 빠뜨려도 헤더 위조가 하위 서비스로 전달되지 않게 하는 안전장치다.
 */
@Component
public class StripUserEmailHeaderFilter implements GlobalFilter, Ordered {

    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain) {
        ServerHttpRequest sanitized = exchange.getRequest().mutate()
                .headers(h -> h.remove(JwtAuthenticationFilter.USER_EMAIL_HEADER))
                .build();
        return chain.filter(exchange.mutate().request(sanitized).build());
    }

    @Override
    public int getOrder() {
        return Ordered.HIGHEST_PRECEDENCE; // 라우트별 필터(JwtAuthenticationFilter)보다 먼저 실행
    }
}
