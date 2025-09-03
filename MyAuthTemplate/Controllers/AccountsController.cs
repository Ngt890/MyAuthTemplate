using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.EntityFrameworkCore;
using MyAuthTemplate.DTOS;
using MyAuthTemplate.Models;
using MyAuthTemplate.Service;

namespace MyAuthTemplate.Controllers
{
    [Route("api/[controller]")]
    [ApiController]
    public class AccountsController : ControllerBase
    {
  

        private readonly UserManager<ApplicationUser> _userManager;
        private readonly SignInManager<ApplicationUser> _signInManager;
        private readonly JwtTokenGenerator _tokenGenerator;

        public AccountsController(UserManager<ApplicationUser> userManager,
            SignInManager<ApplicationUser> signInManager,JwtTokenGenerator tokenGenerator)
        {
            _userManager = userManager;
            _signInManager = signInManager;
           _tokenGenerator = tokenGenerator;
        }

        #region  Register
        // POST: api/Accounts/Register
        [HttpPost("Register")]
        public async Task<IActionResult> Register([FromBody] RegisterDto model)

        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            var user = new ApplicationUser
            {
                UserName = model.Email,
                Email = model.Email,
                FirstName = model.FirstName,
                LastName = model.LastName
            };
            var result = _userManager.CreateAsync(user, model.Password);
            if (!result.Result.Succeeded)
            {
                return BadRequest(result.Result.Errors);
            }

            return Ok("User registered successfully");




        }
        #endregion

        #region LoginUsingCookie

        // POST: api/Accounts/Login
        [HttpPost("LoginUsingCookie")]
        public async Task<IActionResult> LoginUsingCookie([FromBody] LoginDto model)
        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);
            var user = await _userManager.FindByEmailAsync(model.Email);
            if (user != null && await _userManager.CheckPasswordAsync(user, model.Password))
            {
                await _signInManager.SignInAsync(user, isPersistent: false);
                return Ok("Logged in successfully with cookies");
            }
            return Unauthorized("Invalid credentials");
        }

        #endregion


        #region LogOut
        [HttpPost("logout")]
            public async Task<IActionResult> Logout()
            {
                await _signInManager.SignOutAsync(); // يمسح الكوكي
                return Ok(new { Message = "User logged out successfully" });
            }

        #endregion

        #region EndPointForAdmin
        [Authorize(Roles = "Admin")]
        [HttpGet("admin-data")]
        public IActionResult AdminData()
        {
            return Ok("Only Admins can see this data.");
        }
        #endregion

        #region UpdateProfile
        [Authorize]
        [HttpPut("update-profile")]
        public async Task<IActionResult> UpdateProfile(UpdateProfileDto model)
        {
            var user = await _userManager.GetUserAsync(User);
            if (user == null)
                return NotFound("User not found.");
            user.FirstName = model.FirstName;
            user.LastName = model.LastName;

            if (user.Email != model.Email)
            {
                user.Email = model.Email;
                user.UserName = model.Email; // لو UserName = Email
            }

            var result = await _userManager.UpdateAsync(user);

            if (!result.Succeeded)
                return BadRequest(result.Errors);

            return Ok("Profile updated successfully!");
        }


        #endregion

        #region  ChangePassword
        [Authorize]
        [HttpPost("change-password")]
        public async Task<IActionResult> ChangePassword(ChangePasswordDto model)
        {
            if (model.NewPassword != model.ConfirmNewPassword)
                return BadRequest("New passwords do not match.");

            var user = await _userManager.GetUserAsync(User);
            if (user == null)
                return NotFound("User not found.");
            var result = await _userManager.ChangePasswordAsync(user, model.CurrentPassword, model.NewPassword);

            if (!result.Succeeded)
                return BadRequest(result.Errors);

            return Ok("Password changed successfully!");
        }
        #endregion

        #region RegisterWithToken

        // POST: api/Accounts/Register
        [HttpPost("RegisterUsingJwt")]
       
        public async Task<IActionResult> RegisterUsingJwt([FromBody] RegisterDto model)
        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            var user = new ApplicationUser
            {
                UserName = model.Email,
                Email = model.Email,
                FirstName = model.FirstName,
                LastName = model.LastName
            };

            // Create user
            var result = await _userManager.CreateAsync(user, model.Password);

            if (!result.Succeeded)
                return BadRequest(result.Errors);

            // Generate tokens AFTER user creation
            var accessToken = await _tokenGenerator.CreateJwtToken(user); // string
            var refreshToken = _tokenGenerator.GenerateRefreshToken();

            user.RefreshToken = refreshToken;
            user.RefreshTokenExpiryTime = DateTime.UtcNow.AddDays(7);

            // Update user safely
            await _userManager.UpdateAsync(user);

            return Ok(new
            {
                Message = "User registered successfully",
                AccessToken = accessToken,
                RefreshToken = refreshToken
            });
        }

        #endregion


        #region  Login Using JWT Token
        [HttpPost("loginUsingJWT")]
        public async Task<IActionResult> LoginUsingJWT([FromBody] LoginDto model)
        {
            if (!ModelState.IsValid)
                return BadRequest(ModelState);

            var user = await _userManager.FindByEmailAsync(model.Email);
            if (user == null || !await _userManager.CheckPasswordAsync(user, model.Password))
                return Unauthorized("Invalid credentials");

            // Generate Access Token
            var accessToken = await _tokenGenerator.CreateJwtToken(user);

            // Generate Refresh Token
            var refreshToken = _tokenGenerator.GenerateRefreshToken();

            // Save refresh token to user
            user.RefreshToken = refreshToken;
            user.RefreshTokenExpiryTime = DateTime.UtcNow.AddDays(7);

            await _userManager.UpdateAsync(user);

            return Ok(new
            {
                AccessToken = accessToken,
                RefreshToken = refreshToken,
                Expiration = DateTime.UtcNow.AddHours(1)
            });
        }




        #endregion

        #region  Refresh Token
        [HttpPost("refresh")]
        public async Task<IActionResult> Refresh([FromBody] string refreshToken)
        {
            var user = await _userManager.Users
                .FirstOrDefaultAsync(u => u.RefreshToken == refreshToken);

            if (user == null || user.RefreshTokenExpiryTime <= DateTime.UtcNow)
                return Unauthorized("Invalid or expired refresh token");

            var accessToken = _tokenGenerator.CreateJwtToken(user);
            var newRefreshToken = _tokenGenerator.GenerateRefreshToken();

            user.RefreshToken = newRefreshToken;
            user.RefreshTokenExpiryTime = DateTime.UtcNow.AddDays(7);

            await _userManager.UpdateAsync(user);

            return Ok(new
            {
                AccessToken = accessToken,
                RefreshToken = newRefreshToken
            });
        }

        #endregion

    }
}
