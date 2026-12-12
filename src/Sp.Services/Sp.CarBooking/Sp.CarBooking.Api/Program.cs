using Microsoft.AspNetCore.Hosting;
using Microsoft.Extensions.Hosting;

namespace Sp.CarBooking.Api
{
    public class Program
    {
        public static void Main(string[] args)
        {
            CreateHostBuilder(args).Build().Run();
        }

        // AI-CICD-01 P2: generic host. WebHost.CreateDefaultBuilder is obsolete in .NET 10 and ignores
        // ASPNETCORE_HTTP_PORTS; the generic host honours the image default (8080). Startup is unchanged.
        public static IHostBuilder CreateHostBuilder(string[] args) =>
            Host.CreateDefaultBuilder(args)
                .ConfigureWebHostDefaults(webBuilder => webBuilder.UseStartup<Startup>());
    }
}
