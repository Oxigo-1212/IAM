Đề bài: Xây dựng Dịch vụ IAM với Spring Boot, PostgreSQL và JWT
Mục tiêu:
    • Xây dựng một dịch vụ IAM cung cấp các API RESTful cho việc quản lý người dùng và xác thực.
    • Áp dụng kiến thức về Spring Boot, Spring Security, JWT, và PostgreSQL.
    • Hiểu về các nguyên tắc bảo mật trong phát triển ứng dụng web.
Yêu cầu chức năng:
    1. Đăng ký tài khoản (Register):
        a. Người dùng có thể đăng ký tài khoản mới bằng email và mật khẩu.
        b. Kiểm tra xem email đã tồn tại hay chưa.
        c. Mật khẩu phải được mã hóa (sử dụng BCrypt hoặc Argon2).
    2. Đăng nhập (Login):
        a. Người dùng có thể đăng nhập bằng email và mật khẩu.
        b. Sau khi đăng nhập thành công, trả về JWT token để sử dụng cho các yêu cầu tiếp theo.
    3. Xác thực bằng JWT:
        a. Sử dụng JWT để xác thực người dùng cho các API bảo mật.
        b. Token phải có thời hạn và cơ chế làm mới token (refresh token) (nếu có thể).
        c. Tích hợp redis
    4. Xem thông tin cá nhân (Get Profile):
        a. Người dùng có thể xem thông tin cá nhân của mình.
        b. Bao gồm các thông tin như họ tên, email, số điện thoại, địa chỉ, ngày sinh, ảnh đại diện,...
    5. Cập nhật thông tin cá nhân (Update Profile):
        a. Người dùng có thể cập nhật thông tin cá nhân của mình.
        b. Kiểm tra và xác thực dữ liệu đầu vào.
    6. Đổi mật khẩu (Change Password):
        a. Người dùng có thể thay đổi mật khẩu của mình.
        b. Yêu cầu nhập mật khẩu cũ để xác thực.
    7. Quên mật khẩu (Forgot Password):
        a. Người dùng có thể yêu cầu đặt lại mật khẩu nếu quên.
        b. Gửi email chứa liên kết hoặc mã xác nhận để đặt lại mật khẩu.
        c. Thực hiện đặt lại mật khẩu sau khi xác thực liên kết hoặc mã xác nhận.
    8. Đăng xuất (Logout):
        a. Thực hiện cơ chế đăng xuất người dùng (nếu có thời gian, triển khai cơ chế hủy token hoặc danh sách đen token).
Gợi ý thêm các chức năng liên quan tới user và profile:
    • Xác thực hai yếu tố (Two-Factor Authentication):
        ◦ Triển khai cơ chế xác thực hai lớp bằng cách gửi mã OTP qua email hoặc SMS.
    • Cập nhật ảnh đại diện (Profile Picture Upload):
        ◦ Cho phép người dùng tải lên và cập nhật ảnh đại diện.
        ◦ Lưu trữ ảnh trên server hoặc dịch vụ lưu trữ.
    • Thông báo qua email:
        ◦ Gửi email xác nhận khi đăng ký tài khoản.
        ◦ Gửi email thông báo khi thay đổi thông tin cá nhân hoặc mật khẩu.
    • Hoạt động người dùng (User Activity Logs):
        ◦ Ghi lại các hoạt động quan trọng của người dùng, như đăng nhập, đăng xuất, thay đổi mật khẩu.
Yêu cầu kỹ thuật:
    • Ngôn ngữ và Framework:
        ◦ Java (khuyến nghị sử dụng Java 17 hoặc mới hơn).
        ◦ Spring Boot (phiên bản mới nhất).
        ◦ Spring Security để quản lý xác thực và phân quyền.
        ◦ Sử dụng JWT cho việc xác thực người dùng.
    • Cơ sở dữ liệu:
        ◦ PostgreSQL để lưu trữ thông tin người dùng và các dữ liệu liên quan.
        ◦ Sử dụng Spring Data JPA hoặc Hibernate để tương tác với cơ sở dữ liệu.
    • Bảo mật:
        ◦ Mã hóa mật khẩu người dùng (sử dụng BCryptPasswordEncoder).
        ◦ Bảo vệ các API bằng cách sử dụng cơ chế xác thực và phân quyền của Spring Security.
        ◦ Kiểm tra và ngăn chặn các lỗ hổng bảo mật phổ biến (SQL Injection, XSS, CSRF). ◦ Sử dụng HTTPS (SSL/TLS) cho giao tiếp an toàn (nếu có thể).
    • API RESTful:
        ◦ Tuân thủ các nguyên tắc thiết kế API RESTful.
        ◦ Sử dụng các phương thức HTTP phù hợp (GET, POST, PUT, DELETE).
        ◦ Trả về mã trạng thái HTTP tương ứng với kết quả thực hiện.
    • Xử lý lỗi và thông báo:
        ◦ Xử lý và trả về thông báo lỗi rõ ràng cho người dùng khi có lỗi xảy ra.
        ◦ Sử dụng cơ chế Exception Handler của Spring Boot.

Đề bài  Xây dựng IAM Service 2 

1. Tích hợp Keycloak như một Identity Server 

    Hệ thống cho phép lựa chọn bật/tắt sử dụng Keycloak thông qua cấu hình: 

    Khi bật Keycloak: 

    Xác thực request: Khi người dùng gọi tới /login thì trả về thông báo yêu cầu người dùng truy cập trang đăng nhập USER của keycloak (Trang này có thể dùng trang mặc định của keycloak hoặc viết 1 trang web riêng tích hợp keycloak.js). Mở trình duyệt vào trang đăng nhập, Sau khi đăng nhập lấy được access_token. Dùng Bearer access token đó gắn vào các request, mỗi request  kiểm tra thông tin user trong database của iam, nếu database của iam có thì mới cho thực hiện request. 

    Register: Tạo tài khoản trên Keycloak và đồng bộ với database nội bộ. 

    Logout: Gọi API logout của Keycloak. 

    Refresh Token: Làm mới token từ Keycloak. 

    Khi tắt Keycloak (selft-idp): 

    Sử dụng thông tin user trong database nội bộ. 

2. API quản lý người dùng 

    Yêu cầu các API quản lý người dùng: 

    Tạo user. 

    Xoá mềm user. 

    Khoá/Mở khoá user. 

    Reset mật khẩu. 

    Xem danh sách user (hỗ trợ tìm kiếm và phân trang). 

    Xem thông tin chi tiết của user. 

    Gán vai trò cho user. 

    Tất cả API phải hỗ trợ cả self-IDP và tích hợp Keycloak. 

3. Phân quyền RBAC 

    Thêm tính năng RBAC với các API quản lý: 

    CRUD quyền. 

    CRUD vai trò. 

    Gán quyền cho vai trò. 

    Gán vai trò cho user. 

    Sử dụng @PreAuthorize hasPermission() để xác định quyền cho từng API. 

4. Chức năng xóa mềm 

    Tất cả hành động xóa trong hệ thống phải là xóa mềm, sử dụng trường deleted. 

5. AuditorAware 

    Ghi nhận người thực hiện các thay đổi trong hệ thống (Auditor). 

6. Pagination 

    Hỗ trợ phân trang cho các API lấy danh sách (user, vai trò, quyền). 

7. Tích hợp Swagger 

    Tích hợp Swagger để tự động sinh tài liệu API. 

    Viết thông tin về dự án trên Readme.MD của Github để khi vào thấy được thông tin dự án luôn (Liệt kê các công nghệ spring boot sử dụng, các chức năng nổi bật mà các bạn tâm đắc). 

8. Logging 

    Yêu cầu logging với các thông tin: 

    Log theo ngày (log rolling). 

    Log request, response và exception. 

    Không log thông tin nhạy cảm như mật khẩu. 

9. Vai trò hệ thống 

    Tạo các vai trò mặc định: 

    Quản lý người dùng: Có quyền truy cập các API quản lý user. 

    Quản trị hệ thống: Có quyền truy cập các API quản lý quyền và vai trò. 

10. Tính năng nâng cao (Không bắt buộc) 

    Thêm chức năng cho phép user đổi mật khẩu khi sử dụng Keycloak làm Identity Server. 

    Tích hợp Google SSO. 
