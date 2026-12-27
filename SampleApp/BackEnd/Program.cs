using Microsoft.AspNetCore.OpenApi;
using Microsoft.Extensions.Options;
using Scalar.AspNetCore;
using System.Text;
using Microsoft.Extensions.Compliance.Redaction;
using Microsoft.Extensions.Compliance.Classification;
using OpenTelemetry.Logs;
using OpenTelemetry.Resources;
using Microsoft.AspNetCore.Identity;
using System.ComponentModel;
using Microsoft.AspNetCore.Mvc;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
// Learn more about configuring OpenAPI at https://aka.ms/aspnet/openapi
builder.Services.AddRedaction(options =>
{
    options.SetRedactor<ErasingRedactor>(new DataClassificationSet(DataTaxonomy.SensitiveData));
    options.SetHmacRedactor(hmac =>
    {
        hmac.Key = Convert.ToBase64String(Encoding.UTF8.GetBytes("TestSecretKeyMustBeAtLeast32BytesLong!"));
        hmac.KeyId = 1;
    }, new DataClassificationSet(DataTaxonomy.PersonalData));
});
builder.Services.AddOpenApi(options =>
{
    // current workaround for port forwarding in codespaces
    // https://github.com/dotnet/aspnetcore/issues/57332
    options.AddDocumentTransformer((document, context, ct) =>
    {
        document.Servers = [];
        return Task.CompletedTask;
    });
});

builder.Logging.ClearProviders();
builder.Logging.AddConsole();
builder.Logging.EnableRedaction();
var app = builder.Build();

app.MapPost("/login-unredacted", ([FromBody] LoginRequest request, ILogger<Program> logger) =>
{
    logger.LogInformation(
        "Unredacted login attempt for {Email} with password {Password}",
        request.Email,
        request.Password);

    return Results.Ok("Logged unredacted");
});

app.MapPost("/login-redacted", ([FromBody] LoginRequest request, ILogger<Program> logger) =>
{
    logger.LogRedactedLogin(request.Email, request.Password);
    logger.LogRedactedDto(request);

    return Results.Ok("Logged redacted");
});


// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.MapOpenApi();
    app.MapScalarApiReference();
}

app.UseHttpsRedirection();

app.Run();

public record LoginRequest(
    [property: PersonalData] string Email,
    [property: SensitiveData] string Password
);

public static class DataTaxonomy
{
    public static DataClassification SensitiveData => new("TestApp", nameof(SensitiveData));
    public static DataClassification PersonalData => new("TestApp", nameof(PersonalData));
}

public sealed class SensitiveDataAttribute() : DataClassificationAttribute(DataTaxonomy.SensitiveData);
public sealed class PersonalDataAttribute() : DataClassificationAttribute(DataTaxonomy.PersonalData);

public static partial class AppLogs
{
    [LoggerMessage(LogLevel.Information, "Redacted parameter login for {Email} with password {Password}")]
    public static partial void LogRedactedLogin(
        this ILogger logger,
        [PersonalData] string email,
        [SensitiveData] string password);

    [LoggerMessage(LogLevel.Information, "Redacted DTO login attempt")]
    public static partial void LogRedactedDto(
        this ILogger logger,
        [LogProperties] LoginRequest request);
}