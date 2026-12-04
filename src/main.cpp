#include <iostream>
#include <string_view>

int main()
{
	constexpr std::string_view projectName{
		"SecureTunnel-CPP"
	};

	constexpr std::string_view version{
		"0.1.0"
	};

	std::cout << projectName << '\n';
	std::cout << "Version: " << version << '\n';
	std::cout << "VPN engine initialized. \n";

	return 0;
}
