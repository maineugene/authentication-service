package com.innowise.authservice.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import lombok.Data;

@Data
public class RegisterCredentialsRequest {

    @NotNull
    private Long userId;

    @NotBlank
    private String login;

    @NotBlank
    private String password;
}
