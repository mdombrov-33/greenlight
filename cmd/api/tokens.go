package main

import (
	"errors"
	"net/http"
	"time"

	"github.com/mdombrov-33/greenlight/internal/data"
	"github.com/mdombrov-33/greenlight/internal/validator"
)

func (app *application) createAuthenticationTokenHandler(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	if err := app.readJSON(w, r, &input); err != nil {
		app.badRequestResponse(w, r, err)
		return
	}
	v := validator.New()
	data.ValidateEmail(v, input.Email)
	data.ValidatePasswordPlaintext(v, input.Password)
	if !v.Valid() {
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	user, err := app.models.Users.GetByEmail(input.Email)
	if errors.Is(err, data.ErrRecordNotFound) {
		app.invalidCredentialsResponse(w, r)
		return
	}
	if err != nil {
		app.serverErrorResponse(w, r, err)
		return
	}
	match, err := user.Password.Matches(input.Password)
	if err != nil {
		app.serverErrorResponse(w, r, err)
		return
	}
	if !match {
		app.invalidCredentialsResponse(w, r)
		return
	}
	token, err := app.models.Tokens.New(user.ID, 24*time.Hour, data.ScopeAuthentication)
	if err != nil {
		app.serverErrorResponse(w, r, err)
		return
	}
	if err := app.writeJSON(w, http.StatusCreated, envelope{"authentication_token": token}, nil); err != nil {
		app.serverErrorResponse(w, r, err)
	}
}

func (app *application) createPasswordResetTokenHandler(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Email string `json:"email"`
	}
	if err := app.readJSON(w, r, &input); err != nil {
		app.badRequestResponse(w, r, err)
		return
	}
	v := validator.New()
	data.ValidateEmail(v, input.Email)
	if !v.Valid() {
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	user, err := app.models.Users.GetByEmail(input.Email)
	if err != nil && !errors.Is(err, data.ErrRecordNotFound) {
		app.serverErrorResponse(w, r, err)
		return
	}
	if err == nil && user.Activated {
		token, err := app.models.Tokens.New(user.ID, 45*time.Minute, data.ScopePasswordReset)
		if err != nil {
			app.serverErrorResponse(w, r, err)
			return
		}
		app.background(func() {
			if err := app.mailer.Send(user.Email, "user_password_reset", map[string]string{"Name": user.Name, "Token": token.Plaintext}); err != nil {
				app.logger.PrintError(err, nil)
			}
		})
	}
	if err := app.writeJSON(w, http.StatusAccepted, envelope{"message": "if the address is registered, an email will be sent with password reset instructions"}, nil); err != nil {
		app.serverErrorResponse(w, r, err)
	}
}

// A user who lost the first email can request a replacement activation token.
func (app *application) createActivationTokenHandler(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Email string `json:"email"`
	}
	if err := app.readJSON(w, r, &input); err != nil {
		app.badRequestResponse(w, r, err)
		return
	}
	v := validator.New()
	data.ValidateEmail(v, input.Email)
	if !v.Valid() {
		app.failedValidationResponse(w, r, v.Errors)
		return
	}
	user, err := app.models.Users.GetByEmail(input.Email)
	if err != nil && !errors.Is(err, data.ErrRecordNotFound) {
		app.serverErrorResponse(w, r, err)
		return
	}
	if err == nil && !user.Activated {
		token, err := app.models.Tokens.New(user.ID, 3*24*time.Hour, data.ScopeActivation)
		if err != nil {
			app.serverErrorResponse(w, r, err)
			return
		}
		app.background(func() {
			if err := app.mailer.Send(user.Email, "user_welcome", map[string]string{"Name": user.Name, "Token": token.Plaintext}); err != nil {
				app.logger.PrintError(err, nil)
			}
		})
	}
	if err := app.writeJSON(w, http.StatusAccepted, envelope{"message": "if the address needs activation, an email will be sent with instructions"}, nil); err != nil {
		app.serverErrorResponse(w, r, err)
	}
}
