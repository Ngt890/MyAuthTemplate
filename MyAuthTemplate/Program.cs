using Microsoft.AspNetCore.Authentication.JwtBearer;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Identity;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using MyAuthTemplate;
using MyAuthTemplate.Models;
using MyAuthTemplate.JWT;
using System.Text;
using MyAuthTemplate.Service;
var builder = WebApplication.CreateBuilder(args);

#region ConnectionWithSQl
builder.Services.AddDbContext<ApplicationDbContext>(options =>
    options.UseSqlServer(builder.Configuration.GetConnectionString
    ("DefaultConnection")));
#endregion
#region Adding Identity And Cookie

builder.Services.AddIdentity<ApplicationUser, IdentityRole>


    (options=>
{
    options.Password.RequiredLength = 8;
    options.Password.RequireUppercase = true;
    options.Password.RequireLowercase = true;

    options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(10);
    options.Lockout.MaxFailedAccessAttempts = 5;
    options.Lockout.AllowedForNewUsers = true;

    options.User.RequireUniqueEmail = true;

}
)

    .AddEntityFrameworkStores<ApplicationDbContext>()
.AddDefaultTokenProviders();

// Register Cookie of identity
builder.Services.ConfigureApplicationCookie(options =>
{
    options.LoginPath= "/api/Accounts/login";
}
);

#endregion
builder.Services.AddControllers();
builder.Services.AddScoped<JwtTokenGenerator>();

// Learn more about configuring Swagger/OpenAPI at https://aka.ms/aspnetcore/swashbuckle
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

#region JWT
builder.Services.Configure<JwtSettings>(builder.Configuration.GetSection("Jwt"));

builder.Services.AddAuthentication(options =>
{
    options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
    options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;

}
).AddJwtBearer(options =>
{
    options.TokenValidationParameters = new Microsoft.IdentityModel.Tokens.TokenValidationParameters
    {
        ValidateIssuer = true,
        ValidateAudience = true,
        ValidateLifetime = true,
        ValidateIssuerSigningKey = true,
        ValidIssuer = builder.Configuration["Jwt:Issuer"],
        ValidAudience = builder.Configuration["Jwt:Audience"],
        IssuerSigningKey = new SymmetricSecurityKey
        (Encoding.UTF8.GetBytes(builder.Configuration["Jwt:Key"]))
      
    };
});

#endregion

var app = builder.Build();
#region Assigning Role Explicitly 
using var scope = app.Services.CreateScope() ;
var rolemanager = scope.ServiceProvider.GetRequiredService<RoleManager<IdentityRole>>();
var usermanager = scope.ServiceProvider.GetRequiredService<UserManager<ApplicationUser>>();

if (! await rolemanager.RoleExistsAsync("Admin"))
     await rolemanager.CreateAsync(new IdentityRole("Admin"));
//AssignRole To User
var user =await usermanager.FindByEmailAsync("noura@test.com");
if (user != null && !await usermanager.IsInRoleAsync(user, "Admin"))
    await usermanager.AddToRoleAsync(user, "Admin");

#endregion

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseHttpsRedirection();

app.UseCookiePolicy(new CookiePolicyOptions
{
    MinimumSameSitePolicy = SameSiteMode.Strict,
    Secure = CookieSecurePolicy.Always,
    CheckConsentNeeded = context => false

});
app.UseAuthentication();
app.UseAuthorization();

app.MapControllers();

app.Run();
