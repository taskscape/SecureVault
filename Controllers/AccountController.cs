using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using SecureVault.Models;
using SecureVault.Services;

namespace SecureVault.Controllers;

public class AccountController : Controller
{
    private readonly JsonDataStore _store;

    public AccountController(JsonDataStore store)
    {
        _store = store;
    }

    [HttpGet]
    public IActionResult Login()
    {
        if (IsLoggedIn)
        {
            return RedirectToAction("Index", "Entries");
        }

        return View(new LoginViewModel());
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    [EnableRateLimiting("login")]
    public IActionResult Login(LoginViewModel model)
    {
        var sourceAddress = HttpContext.Connection.RemoteIpAddress?.ToString() ?? "unknown";
        if (string.IsNullOrWhiteSpace(model.Username) || string.IsNullOrWhiteSpace(model.Password))
        {
            _store.LogFailedLogin(model.Username, sourceAddress);
            ViewData["Error"] = "Username and password are required.";
            return View(model);
        }

        if (!_store.ValidateUser(model.Username, model.Password))
        {
            _store.LogFailedLogin(model.Username, sourceAddress);
            ViewData["Error"] = "Invalid username or password.";
            return View(model);
        }

        HttpContext.Session.SetString("username", model.Username);
        _store.LogLogin(model.Username);

        return RedirectToAction("Index", "Entries");
    }

    [HttpPost]
    [ValidateAntiForgeryToken]
    public IActionResult Logout()
    {
        HttpContext.Session.Clear();
        return RedirectToAction("Login");
    }

    private bool IsLoggedIn => !string.IsNullOrEmpty(HttpContext.Session.GetString("username"));
}
