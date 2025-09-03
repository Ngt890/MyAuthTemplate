using Microsoft.AspNetCore.Identity;
using MyAuthTemplate.JWT;

namespace MyAuthTemplate.Models
{
    public class ApplicationUser: IdentityUser

    {
        public string? FirstName { get; set; }

        public string? LastName { get; set; }

        public string? RefreshToken { get; set; }
        public DateTime? RefreshTokenExpiryTime { get; set; }
    }
}
