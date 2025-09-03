using Microsoft.AspNetCore.Identity.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore;
using MyAuthTemplate.JWT;
using MyAuthTemplate.Models;

namespace MyAuthTemplate
{
    public class ApplicationDbContext: IdentityDbContext<ApplicationUser>
    {
        public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options):base(options)   
        {
            
        }
        public DbSet<RefreshToken> RefreshTokens { get; set; }

    }
}
