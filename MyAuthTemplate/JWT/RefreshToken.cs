using MyAuthTemplate.Models;

namespace MyAuthTemplate.JWT
{
    public class RefreshToken
    {
        public int Id { get; set; }
        public string Token { get; set; }         
        public DateTime Expires { get; set; }     
        public bool IsExpired => DateTime.UtcNow >= Expires;
        public DateTime Created { get; set; } 
        public DateTime? Revoked { get; set; } 
        public string UserId { get; set; }
        public ApplicationUser User { get; set; }
    }
}
