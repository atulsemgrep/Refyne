package com.snowflake.ppe.coldbrew.auth.config;

import static net.logstash.logback.argument.StructuredArguments.kv;

import java.util.Map;

import org.springframework.security.authentication.AuthenticationServiceException;
import org.springframework.security.oauth2.client.registration.ClientRegistrationRepository;
import org.springframework.security.oauth2.client.web.AuthorizationRequestRepository;
import org.springframework.security.oauth2.client.web.HttpSessionOAuth2AuthorizationRequestRepository;
import org.springframework.security.oauth2.core.endpoint.OAuth2AuthorizationRequest;
import org.springframework.security.oauth2.core.endpoint.OAuth2ParameterNames;
import org.springframework.util.StringUtils;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.snowflake.ppe.coldbrew.core.context.RequestAttributes;
import com.snowflake.ppe.coldbrew.core.exceptions.MissingRequiredFieldException;
import com.snowflake.ppe.coldbrew.numeracy.oauth.NumeracyOAuth;
import com.snowflake.ppe.coldbrew.numeracy.oauth.NumeracyOauthState;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

/**
 * Repository that can "make up" oauth requests
 */
@RequiredArgsConstructor
@Slf4j
public class SnowflakeAuthorizationRequestRepository implements
                                                     AuthorizationRequestRepository<OAuth2AuthorizationRequest> {

    final ClientRegistrationRepository clientRegistrationRepository;
    final ObjectMapper objectMapper;
    final HttpSessionOAuth2AuthorizationRequestRepository delegate = new HttpSessionOAuth2AuthorizationRequestRepository();

    @Override
    public OAuth2AuthorizationRequest loadAuthorizationRequest(HttpServletRequest request) {

        OAuth2AuthorizationRequest oauthReq = delegate.loadAuthorizationRequest(request);
        return generateOauthRequestIfIdpInitiated(oauthReq, request);
    }

    @Override
    public void saveAuthorizationRequest(OAuth2AuthorizationRequest authorizationRequest,
                                         HttpServletRequest request,
                                         HttpServletResponse response) {
        delegate.saveAuthorizationRequest(authorizationRequest, request, response);
    }

    @Override
    public OAuth2AuthorizationRequest removeAuthorizationRequest(HttpServletRequest request,
                                                                 HttpServletResponse response) {

        OAuth2AuthorizationRequest oauthReq = delegate.loadAuthorizationRequest(request);
        return generateOauthRequestIfIdpInitiated(oauthReq, request);
    }

    /**
     * Snowflake has a special "idpInitiated" login flow, not part of the oauth
     * spec, that immediately sends the request to complete-oauth. See auth.md for
     * details. This method will create a "fake" oauth2 authorization request for
     * Spring Boot to pair with the oauth response from Snowflake.
     * <p>
     * This method MUST be paired with a check in complete-oauth. This method must
     * not be exported as it is tightly coupled logic.
     *
     * @param oauthReq The existing oauth request (if saved on the session), or
     *                 null. If null, will auto-generate an authorization request.
     * @param req      Servlet request
     * @return
     */
    private OAuth2AuthorizationRequest generateOauthRequestIfIdpInitiated(OAuth2AuthorizationRequest oauthReq,
                                                                          HttpServletRequest req) {

        // If the delegate doesn't have it, try to construct one, assume idpInitiated.
        if (oauthReq == null) {
            req.setAttribute(RequestAttributes.POTENTIALLY_IDP_INITIATED, true);

            var stateStr = req.getParameter(NumeracyOAuth.STATE_KEY);
            try {
                if (!StringUtils.hasText(stateStr)) {
                    throw new MissingRequiredFieldException(NumeracyOAuth.STATE_KEY);
                }
                var state = objectMapper.readValue(stateStr, NumeracyOauthState.class);

                // When getting into this situation, the "state" parameter should only contain
                // url.
                var snowflakeUrl = state.getUrl();
                if (!StringUtils.hasText(snowflakeUrl)) {
                    throw new MissingRequiredFieldException("state.url");
                }

                /**
                 * State param has three formats: - From GS (containing only url): idpInitiated
                 * - From GS (containing accountActivation and inFlightCtx): trial account login
                 * - From Snowsight: Includes browserUrl, csrf, etc
                 */

                // Thus, if the state parameter contains any of the csrf/request protection
                // tokens, we must reject it as invalid. Otherwise assume it's a weird GS Path.
                if (state.getBrowserUrl() != null || state.getCsrf() != null || state.getOauthNonce() != null
                        || state.getWindowId() != null) {
                    log.info("Cannot find oauth request", kv("state", state));
                    return null;
                }

                var clientRegistrationId = NumeracyOAuth.sanitizeClientRegistrationString(snowflakeUrl);
                var clientRegistration = clientRegistrationRepository.findByRegistrationId(clientRegistrationId);

                oauthReq = OAuth2AuthorizationRequest.authorizationCode()
                                                     .authorizationUri(clientRegistration.getProviderDetails()
                                                                                         .getAuthorizationUri())
                                                     .redirectUri(clientRegistration.getRedirectUri())
                                                     .clientId(clientRegistration.getClientId())
                                                     .attributes(Map.of(OAuth2ParameterNames.REGISTRATION_ID,
                                                                        clientRegistrationId))
                                                     .state(stateStr)
                                                     .build();
            }
            catch (JsonProcessingException e) {
                log.atInfo().setCause(e).log("JSON processing failure in oauth sequence", kv("stateStr", stateStr));
                throw new AuthenticationServiceException("Invalid JSON state");
            }
        }
        return oauthReq;
    }

}
