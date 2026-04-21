// PatientController.cs — ASP.NET Core 8 Web API
// DPDPA TEST REPOSITORY — Deliberately seeded violations. Do not deploy.

using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using System.Text.Json;
using System.Net.Http;

namespace SecureHealth.Test;

// ─── Entity ──────────────────────────────────────────────────────────────────

public class Patient
{
    public int Id { get; set; }
    public string Name { get; set; } = "";

    // VIOLATION C1: Aadhaar stored as plain string column — no encryption at rest (Section 8)
    public string AadhaarNumber { get; set; } = "";

    // VIOLATION C1: PAN stored as plain string column (Section 8)
    public string PanNumber { get; set; } = "";

    public string Phone { get; set; } = "";
    public string Email { get; set; } = "";
    public string DateOfBirth { get; set; } = "";
    public string MedicalNotes { get; set; } = "";

    // VIOLATION C2: Consent stored as bool with no associated timestamp, purpose version, or notice text (Section 6)
    public bool ConsentGiven { get; set; } = true; // VIOLATION C2: defaults to true

    // VIOLATION C3: No DeletedAt or RetentionExpiresAt — data never purged (Section 8(7))
    public DateTime CreatedAt { get; set; } = DateTime.UtcNow;
}

// ─── DB Context ───────────────────────────────────────────────────────────────

public class PatientDbContext : DbContext
{
    public PatientDbContext(DbContextOptions<PatientDbContext> options) : base(options) {}
    public DbSet<Patient> Patients => Set<Patient>();
}

// ─── DTOs ─────────────────────────────────────────────────────────────────────

public record RegisterRequest(
    string Name,
    string AadhaarNumber,  // VIOLATION C4: Aadhaar in plain DTO — no tokenisation (Section 8)
    string PanNumber,
    string Phone,
    string Email,
    string DateOfBirth,
    string MedicalNotes
    // VIOLATION C5: No ConsentAccepted field — consent never collected from user (Section 6)
);

// ─── Controller ───────────────────────────────────────────────────────────────

[ApiController]
[Route("api/[controller]")]
public class PatientController : ControllerBase
{
    private readonly PatientDbContext _db;
    private readonly ILogger<PatientController> _logger;
    private readonly IHttpClientFactory _http;

    // VIOLATION C6: Connection string hardcoded via appsettings or constant (Section 8)
    private const string PartnerEndpoint = "https://partner.uk.example.com/ingest";
    private const string PartnerApiKey   = "hardcoded-uk-partner-key-55aa";   // VIOLATION C6

    public PatientController(PatientDbContext db, ILogger<PatientController> logger, IHttpClientFactory http)
    {
        _db = db; _logger = logger; _http = http;
    }

    // ── Register ──────────────────────────────────────────────────────────────
    [HttpPost("register")]
    public async Task<IActionResult> Register([FromBody] RegisterRequest req)
    {
        // VIOLATION C7: No age gate — minors can register (Section 9)
        // VIOLATION C5: No consent validation — ConsentGiven hardcoded true

        // VIOLATION C8: Full request object (incl. Aadhaar/PAN) logged at Information level (Section 8)
        _logger.LogInformation("Registering patient: {Request}", JsonSerializer.Serialize(req));

        var patient = new Patient
        {
            Name          = req.Name,
            AadhaarNumber = req.AadhaarNumber,
            PanNumber     = req.PanNumber,
            Phone         = req.Phone,
            Email         = req.Email,
            DateOfBirth   = req.DateOfBirth,
            MedicalNotes  = req.MedicalNotes,
            ConsentGiven  = true // VIOLATION C2, C5
        };

        _db.Patients.Add(patient);
        await _db.SaveChangesAsync();

        // VIOLATION C9: Full entity (with Aadhaar/PAN) returned in 201 response body (Section 8)
        return CreatedAtAction(nameof(GetPatient), new { id = patient.Id }, patient);
    }

    // ── Get Patient — no [Authorize] ──────────────────────────────────────────
    // VIOLATION C10: No [Authorize] attribute — any caller reads any record (Section 8)
    [HttpGet("{id}")]
    public async Task<IActionResult> GetPatient(int id)
    {
        var p = await _db.Patients.FindAsync(id);
        if (p == null) return NotFound();
        return Ok(p); // returns AadhaarNumber, PanNumber, MedicalNotes
    }

    // ── Share with UK partner ─────────────────────────────────────────────────
    [HttpPost("share-partner")]
    public async Task<IActionResult> ShareWithPartner()
    {
        // VIOLATION C11: All patient data forwarded without secondary consent (Section 6,7)
        var all = await _db.Patients.ToListAsync();
        var client = _http.CreateClient();
        client.DefaultRequestHeaders.Add("X-Api-Key", PartnerApiKey);

        // VIOLATION C12: Cross-border transfer to UK server not disclosed in consent (DPDP Rules 2025)
        var resp = await client.PostAsJsonAsync(PartnerEndpoint, all);
        return Ok(new { shared = all.Count, status = resp.StatusCode });
    }

    // ── Delete — no identity check ────────────────────────────────────────────
    // VIOLATION C13: No ownership check — any caller can delete any patient (Sections 11–14)
    [HttpDelete("{id}")]
    public async Task<IActionResult> DeletePatient(int id)
    {
        var p = await _db.Patients.FindAsync(id);
        if (p == null) return NotFound();
        _db.Patients.Remove(p);
        await _db.SaveChangesAsync();
        // VIOLATION C14: No audit event for deletion (Section 8)
        return NoContent();
    }

    // ── Bulk export — unauthenticated ─────────────────────────────────────────
    // VIOLATION C15: Unauthenticated endpoint returns all patient records (Section 8)
    [HttpGet("export-all")]
    public async Task<IActionResult> ExportAll()
    {
        return Ok(await _db.Patients.ToListAsync());
    }

    // ── Search by email ───────────────────────────────────────────────────────
    // VIOLATION C16: No [Authorize] — anyone can enumerate patients by email (Section 8)
    [HttpGet("search")]
    public async Task<IActionResult> Search([FromQuery] string email)
    {
        var results = await _db.Patients.Where(p => p.Email == email).ToListAsync();
        return Ok(results); // returns full PII including Aadhaar/PAN
    }
}

// Program.cs minimal hosting — relevant violations noted:
// VIOLATION C17: app.UseCors(policy => policy.AllowAnyOrigin()) — CORS wildcard (Section 8)
// VIOLATION C18: No DataRetentionService or IHostedService for purging stale records (Section 8(7))
// VIOLATION C19: No GrievanceController or redressal mechanism (Section 13)
// VIOLATION C20: No breach notification service or middleware (Section 8(6))
// VIOLATION C21: HTTPS not enforced in launchSettings — HTTP allowed (Section 8)
