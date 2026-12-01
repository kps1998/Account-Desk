using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;

var builder = WebApplication.CreateBuilder(args);
var data = Environment.GetEnvironmentVariable("ACCOUNT_DATA") ??
    Path.Combine(builder.Environment.ContentRootPath,"data");
Directory.CreateDirectory(data);
builder.Services.AddDbContext<Accounts>(o=>o.UseSqlite(new Microsoft.Data.Sqlite.SqliteConnectionStringBuilder {
    DataSource = Path.Combine(data,"accounts.sqlite")
}.ToString()));
builder.Services.AddIdentity<Member,IdentityRole>(o => {
    o.Password.RequiredLength = 12;
    o.Password.RequireNonAlphanumeric = false;
    o.Lockout.MaxFailedAccessAttempts = 5;
    o.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(5);
}).AddEntityFrameworkStores<Accounts>();
builder.Services.ConfigureApplicationCookie(o => {
    o.Cookie.Name = "account-desk";
    o.Cookie.HttpOnly = true;
    o.Cookie.SameSite = SameSiteMode.Strict;
    o.ExpireTimeSpan = TimeSpan.FromHours(2);
    o.Events.OnRedirectToLogin = ctx => { ctx.Response.StatusCode=401; return Task.CompletedTask; };
    o.Events.OnRedirectToAccessDenied = ctx => { ctx.Response.StatusCode=403; return Task.CompletedTask; };
});
builder.Services.Configure<SecurityStampValidatorOptions>(o=>o.ValidationInterval=TimeSpan.Zero);
builder.Services.AddAntiforgery(o=>o.HeaderName="X-CSRF");
builder.Services.AddAuthorization();
var app=builder.Build();
using(var scope=app.Services.CreateScope())
    scope.ServiceProvider.GetRequiredService<Accounts>().Database.EnsureCreated();
app.UseDefaultFiles();
app.UseStaticFiles();
app.UseAuthentication();
app.UseAuthorization();
app.Use(async (ctx,next) => {
    if(ctx.Request.Path.StartsWithSegments("/api")) {
        ctx.Response.Headers.CacheControl="no-store";
        if (HttpMethods.IsPost(ctx.Request.Method)) {
            try { await ctx.RequestServices.GetRequiredService<IAntiforgery>().ValidateRequestAsync(ctx); }
            catch(AntiforgeryValidationException) { ctx.Response.StatusCode=400; return; }
        }
    }
    await next();
});
app.MapGet("/api/session",(HttpContext c,IAntiforgery csrf)=>Results.Ok(new {
    username=c.User.Identity?.Name, csrf=csrf.GetAndStoreTokens(c).RequestToken
}));
app.MapPost("/api/register",async (Credentials input,UserManager<Member> users) => {
    if(!ValidName(input.Username) || !ValidPassword(input.Password)) return Results.BadRequest(new {error="Use a 3–40 character handle and a 12–128 character password with uppercase, lowercase and a digit."});
    var result=await users.CreateAsync(new Member {UserName=input.Username},input.Password);
    return result.Succeeded ? Results.StatusCode(201) : Results.BadRequest(new {error="Registration declined. Check the password rules or choose a different handle."});
});
app.MapPost("/api/login",async (Credentials input,SignInManager<Member> signIn) => {
    if(!ValidName(input.Username) || !ValidPassword(input.Password)) return Results.Unauthorized();
    var result=await signIn.PasswordSignInAsync(input.Username,input.Password,false,lockoutOnFailure:true);
    return result.Succeeded ? Results.NoContent() : Results.Unauthorized();
});
var account=app.MapGroup("/api/account").RequireAuthorization();
account.MapPost("/password",async (PasswordChange change,HttpContext c,UserManager<Member> users,SignInManager<Member> signIn) => {
    var user=await users.GetUserAsync(c.User);
    if(user==null) return Results.Unauthorized();
    if(!ValidPassword(change.Current) || !ValidPassword(change.Replacement) || change.Current==change.Replacement) return Results.BadRequest();
    var result=await users.ChangePasswordAsync(user,change.Current,change.Replacement);
    if(!result.Succeeded) return Results.BadRequest(new {error="Check your current password and the replacement password rules."});
    await signIn.RefreshSignInAsync(user);
    return Results.NoContent();
});
account.MapPost("/logout",async (SignInManager<Member> signIn)=> {await signIn.SignOutAsync();return Results.NoContent();});
app.Run();

static bool ValidName(string? s) => s is {Length: >=3 and <=40} && s.All(c=>char.IsAsciiLetterOrDigit(c) || c=='-' || c=='_');
static bool ValidPassword(string? s) => s is {Length: >=12 and <=128};
record Credentials(string Username,string Password);
record PasswordChange(string Current,string Replacement);
class Member:IdentityUser {}
class Accounts(DbContextOptions<Accounts> options):IdentityDbContext<Member>(options) {}
